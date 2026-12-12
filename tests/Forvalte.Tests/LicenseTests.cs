using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text.Json;

namespace Forvalte.Tests;

public sealed class LicenseTests
{
    [Theory]
    [InlineData("one_time")]
    [InlineData("subscription")]
    [InlineData("tampered")]
    [InlineData("expired")]
    public void MatchesSharedLicenseVectors(string name)
    {
        using var vectors = ReadVectors();
        var fixture = vectors.RootElement;
        var key = fixture.GetProperty("publicKey").GetString()!;
        var now = DateTimeOffset.FromUnixTimeSeconds(fixture.GetProperty("verificationTime").GetInt64());
        var test = fixture.GetProperty("cases").EnumerateArray().Single(item => item.GetProperty("name").GetString() == name);
        Assert.Equal(test.GetProperty("valid").GetBoolean(), LicenseVerifier.Verify(test.GetProperty("license").GetString()!, key, now));
    }

    [Fact]
    public void RejectsLicenseAtExactExpiryAndWithNoncanonicalEncoding()
    {
        using var vectors = ReadVectors();
        var fixture = vectors.RootElement;
        var key = fixture.GetProperty("publicKey").GetString()!;
        var subscription = fixture.GetProperty("cases").EnumerateArray().Single(item => item.GetProperty("name").GetString() == "subscription");
        string token = subscription.GetProperty("license").GetString()!;
        var expiry = DateTimeOffset.FromUnixTimeSeconds(1799082000);
        Assert.True(LicenseVerifier.Verify(token, key, expiry.AddSeconds(-1)));
        Assert.False(LicenseVerifier.Verify(token, key, expiry));
        Assert.False(LicenseVerifier.Verify(token + "==", key, expiry.AddSeconds(-1)));
        Assert.False(LicenseVerifier.Verify(token, key + "=", expiry.AddSeconds(-1)));
    }

    [Theory]
    [InlineData("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A", "",
        "E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E06522490155" +
        "5FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B")]
    [InlineData("3D4017C3E843895A92B70AA74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660C", "72",
        "92A009A9F0D4CAB8720E820B5F642540A2B27B5416503F8FB3762223EBDB69DA" +
        "085AC1E43E15996E458F3613D0F11D8C387B2EAEB4302AEEB00D291612BB0C00")]
    public void VerifiesRfc8032VectorsAndRejectsMalleableScalar(string publicKey, string message, string signature)
    {
        byte[] key = Convert.FromHexString(publicKey);
        byte[] data = Convert.FromHexString(message);
        byte[] sig = Convert.FromHexString(signature);
        Assert.True(Ed25519.Verify(key, data, sig));

        var scalar = new BigInteger(sig.AsSpan(32), isUnsigned: true);
        var order = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        Assert.True((scalar + order).TryWriteBytes(sig.AsSpan(32), out _, isUnsigned: true));
        Assert.False(Ed25519.Verify(key, data, sig));
    }

    [Fact]
    public void RejectsIdentityAndNoncanonicalPublicKeys()
    {
        var key = new byte[32];
        key[0] = 1;
        // R = B and S = 1 satisfy the verification equation for the identity key on any message.
        var sig = new byte[64];
        Array.Fill(sig, (byte)0x66, 0, 32);
        sig[0] = 0x58;
        sig[32] = 1;
        Assert.False(Ed25519.Verify(key, new byte[] { 0x42 }, sig));
        byte[] noncanonical = Convert.FromHexString("EEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F");
        Assert.False(Ed25519.Verify(noncanonical, new byte[] { 0x42 }, sig));
    }

    private static JsonDocument ReadVectors([CallerFilePath] string testFile = "") =>
        JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(testFile)!, "../../testdata/license-vectors.json")));
}
