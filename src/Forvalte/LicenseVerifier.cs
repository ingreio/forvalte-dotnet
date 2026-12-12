using System.Text;
using System.Text.Json;

namespace Forvalte;

public static class LicenseVerifier
{
    /// <summary>Verify a license against a trusted Ed25519 public key for your app.</summary>
    public static bool Verify(string token, string publicKeyBase64Url, DateTimeOffset? now = null)
    {
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(publicKeyBase64Url)) return false;
        var parts = token.Split('.');
        if (parts.Length != 3 || parts.Any(string.IsNullOrEmpty)) return false;

        try
        {
            using var header = JsonDocument.Parse(Decode(parts[0]));
            if (!HasString(header.RootElement, "alg", "EdDSA") || !HasString(header.RootElement, "typ", "forvalte-license+jwt"))
                return false;

            using var payload = JsonDocument.Parse(Decode(parts[1]));
            var claims = payload.RootElement;
            if (!HasString(claims, "iss", "forvalte")) return false;
            if (claims.TryGetProperty("exp", out var exp) &&
                (exp.ValueKind != JsonValueKind.Number || !exp.TryGetInt64(out long expiry) ||
                 (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() >= expiry)) return false;

            return Ed25519.Verify(Decode(publicKeyBase64Url), Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Decode(parts[2]));
        }
        catch (JsonException) { return false; }
        catch (FormatException) { return false; }
        catch (InvalidOperationException) { return false; }
    }

    private static bool HasString(JsonElement json, string name, string expected) =>
        json.ValueKind == JsonValueKind.Object && json.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String && value.ValueEquals(expected);

    private static byte[] Decode(string encoded)
    {
        string standard = encoded.Replace('-', '+').Replace('_', '/');
        var bytes = Convert.FromBase64String(standard.PadRight((standard.Length + 3) / 4 * 4, '='));
        string canonical = Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        if (canonical != encoded) throw new FormatException("Invalid base64url encoding.");
        return bytes;
    }
}
