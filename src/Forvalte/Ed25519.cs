using System.Numerics;
using System.Security.Cryptography;
using Point = (System.Numerics.BigInteger X, System.Numerics.BigInteger Y, System.Numerics.BigInteger Z, System.Numerics.BigInteger T);

namespace Forvalte;

// RFC 8032 sections 5.1.3, 5.1.4 and 5.1.7. All inputs to this verifier are public.
internal static class Ed25519
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(-121665 * Inverse(121666));
    private static readonly BigInteger SqrtMinusOne = BigInteger.ModPow(2, (P - 1) / 4, P);
    private static readonly Point Identity = (0, 1, 1, 0);
    private static readonly Point BasePoint = Affine(
        BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
        BigInteger.Parse("46316835694926478169428394003475163141307993866256225615783033603165251855960"));

    internal static bool Verify(byte[] key, byte[] message, byte[] signature)
    {
        if (key.Length != 32 || signature.Length != 64) return false;
        var encodedR = signature.AsSpan(0, 32);
        var s = ReadInteger(signature.AsSpan(32));
        if (s >= L || !Decode(key, out var a) || !Decode(encodedR, out var r)) return false;
        // Forvalte keys are nonidentity points in the prime-order subgroup.
        if (Equal(a, Identity) || !Equal(Multiply(a, L), Identity)) return false;

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(encodedR);
        hash.AppendData(key);
        hash.AppendData(message);
        var challenge = ReadInteger(hash.GetHashAndReset()) % L;
        return Equal(Multiply(BasePoint, s), Add(r, Multiply(a, challenge)));
    }

    private static bool Decode(ReadOnlySpan<byte> encoded, out Point point)
    {
        point = default;
        Span<byte> coordinate = stackalloc byte[32];
        encoded.CopyTo(coordinate);
        bool odd = (coordinate[31] & 128) != 0;
        coordinate[31] &= 127;
        var y = ReadInteger(coordinate);
        if (y >= P) return false;

        var ySquared = Mod(y * y);
        var xSquared = Mod((ySquared - 1) * Inverse(Mod(D * ySquared + 1)));
        var x = BigInteger.ModPow(xSquared, (P + 3) / 8, P);
        if (Mod(x * x) != xSquared) x = Mod(x * SqrtMinusOne);
        if (Mod(x * x) != xSquared || (x.IsZero && odd)) return false;
        if ((!x.IsEven) != odd) x = P - x;
        point = Affine(x, y);
        return true;
    }

    // Extended Edwards coordinates avoid field inversion during scalar multiplication.
    private static Point Add(Point left, Point right)
    {
        var a = (left.Y - left.X) * (right.Y - right.X);
        var b = (left.Y + left.X) * (right.Y + right.X);
        var c = Mod(2 * D * left.T * right.T);
        var d = 2 * left.Z * right.Z;
        var e = b - a;
        var f = d - c;
        var g = d + c;
        var h = b + a;
        return (Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    private static Point Multiply(Point point, BigInteger scalar)
    {
        var result = Identity;
        while (!scalar.IsZero)
        {
            if (!scalar.IsEven) result = Add(result, point);
            point = Add(point, point);
            scalar >>= 1;
        }
        return result;
    }

    private static Point Affine(BigInteger x, BigInteger y) => (x, y, 1, Mod(x * y));
    private static bool Equal(Point left, Point right) =>
        Mod(left.X * right.Z - right.X * left.Z).IsZero && Mod(left.Y * right.Z - right.Y * left.Z).IsZero;

    private static BigInteger ReadInteger(ReadOnlySpan<byte> bytes) => new(bytes, isUnsigned: true, isBigEndian: false);
    private static BigInteger Mod(BigInteger value) => (value %= P).Sign < 0 ? value + P : value;
    private static BigInteger Inverse(BigInteger value) => BigInteger.ModPow(value, P - 2, P);
}
