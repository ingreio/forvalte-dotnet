using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Forvalte;

public static class WebhookVerifier
{
    /// <summary>Check a Forvalte-Signature header against the unmodified request body.</summary>
    public static bool Verify(string signatureHeader, byte[] body, string secret, DateTimeOffset? now = null,
        int toleranceSeconds = 300)
    {
        if (string.IsNullOrWhiteSpace(signatureHeader) || body == null || string.IsNullOrEmpty(secret) || toleranceSeconds < 0)
            return false;

        string? stamp = null;
        long timestamp = 0;
        var signatures = new List<byte[]>();
        foreach (string part in signatureHeader.Split(','))
        {
            string field = part.Trim();
            int separator = field.IndexOf('=');
            if (separator <= 0 || separator == field.Length - 1) return false;
            string name = field.Substring(0, separator);
            string value = field.Substring(separator + 1);
            if (name == "t")
            {
                if (stamp != null || !long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out timestamp))
                    return false;
                stamp = value;
            }
            else if (name == "v1")
            {
                var signature = new byte[32];
                if (value.Length != signature.Length * 2) return false;
                for (int i = 0; i < signature.Length; i++)
                    if (!byte.TryParse(value.AsSpan(2 * i, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out signature[i]))
                        return false;
                signatures.Add(signature);
            }
        }

        long current = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        if (stamp == null || signatures.Count == 0 || timestamp < current - toleranceSeconds || timestamp > current + toleranceSeconds)
            return false;
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(secret));
        mac.AppendData(Encoding.ASCII.GetBytes(stamp + "."));
        mac.AppendData(body);
        byte[] digest = mac.GetHashAndReset();
        bool matches = false;
        foreach (byte[] signature in signatures)
            matches |= CryptographicOperations.FixedTimeEquals(digest, signature);
        return matches;
    }
}
