using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Forvalte.Tests;

public sealed class WebhookTests
{
    private const string Secret = "fixture-secret";
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1796572800);
    private static readonly byte[] Body = Encoding.UTF8.GetBytes("{\"event\":\"license.issued\",\"label\":\"café\"}\n");

    [Fact]
    public void AcceptsValidSignatureAndEitherRotationOrder()
    {
        string current = Sign(Now, Secret);
        string previous = Sign(Now, "previous-secret").Split(',')[1];
        string rotated = $"{previous}, {current}";
        Assert.True(WebhookVerifier.Verify(current, Body, Secret, Now));
        Assert.True(WebhookVerifier.Verify(rotated, Body, Secret, Now));
        Assert.True(WebhookVerifier.Verify(rotated, Body, "previous-secret", Now));
        Assert.True(WebhookVerifier.Verify($"{current}, {previous}", Body, Secret, Now));
    }

    [Fact]
    public void RejectsTamperedBodyAndWrongSecret()
    {
        string header = Sign(Now, Secret);
        Assert.False(WebhookVerifier.Verify(header, Body[..^1], Secret, Now));
        Assert.False(WebhookVerifier.Verify(header, Body, "wrong-secret", Now));
    }

    [Theory]
    [InlineData(-301, false)]
    [InlineData(-300, true)]
    [InlineData(300, true)]
    [InlineData(301, false)]
    public void EnforcesToleranceInBothDirections(int offset, bool valid) =>
        Assert.Equal(valid, WebhookVerifier.Verify(Sign(Now.AddSeconds(offset), Secret), Body, Secret, Now));

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(-1, false)]
    public void HonorsCustomTolerance(int seconds, bool valid) =>
        Assert.Equal(valid, WebhookVerifier.Verify(Sign(Now.AddSeconds(1), Secret), Body, Secret, Now, seconds));

    [Theory]
    [InlineData("")]
    [InlineData("t=1796572800")]
    [InlineData("v1=abcd")]
    [InlineData("t=bad,v1=abcd")]
    [InlineData("t=1796572800,v1=abcd")]
    [InlineData("t=1796572800,v1=gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg")]
    [InlineData("t=1796572800,v1")]
    [InlineData("t=9223372036854775808,v1=00")]
    public void RejectsMalformedHeader(string header) => Assert.False(WebhookVerifier.Verify(header, Body, Secret, Now));

    [Fact]
    public void RejectsDuplicateTimestampOrMalformedSignatureAlongsideValidSignature()
    {
        string header = Sign(Now, Secret);
        Assert.False(WebhookVerifier.Verify($"{header},t=1796572800", Body, Secret, Now));
        Assert.False(WebhookVerifier.Verify($"{header},v1=bad", Body, Secret, Now));
    }

    private static string Sign(DateTimeOffset time, string secret)
    {
        string t = time.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        byte[] prefix = Encoding.ASCII.GetBytes(t + ".");
        byte[] signed = [.. prefix, .. Body];
        byte[] digest = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), signed);
        return $"t={t},v1={Convert.ToHexString(digest).ToLowerInvariant()}";
    }
}
