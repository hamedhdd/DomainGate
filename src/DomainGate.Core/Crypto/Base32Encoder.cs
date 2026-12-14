using System.Text;

namespace DomainGate.Core.Crypto;

/// <summary>
/// RFC 4648 Base32 encoder/decoder for TOTP secrets.
/// </summary>
public static class Base32Encoder
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            return string.Empty;

        var outputLength = (data.Length * 8 + 4) / 5;
        var sb = new StringBuilder(outputLength);
        int buffer = data[0];
        int next = 1;
        int bitsLeft = 8;

        while (bitsLeft > 0 || next < data.Length)
        {
            if (bitsLeft < 5)
            {
                if (next < data.Length)
                {
                    buffer <<= 8;
                    buffer |= data[next++] & 0xFF;
                    bitsLeft += 8;
                }
                else
                {
                    int pad = 5 - bitsLeft;
                    buffer <<= pad;
                    bitsLeft += pad;
                }
            }

            int index = (buffer >> (bitsLeft - 5)) & 0x1F;
            bitsLeft -= 5;
            sb.Append(Alphabet[index]);
        }

        return sb.ToString();
    }

    public static byte[] Decode(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return [];

        var cleaned = input.Trim().Replace(" ", "").Replace("-", "").TrimEnd('=').ToUpperInvariant();
        if (cleaned.Length == 0)
            return [];

        var output = new byte[cleaned.Length * 5 / 8];
        int buffer = 0;
        int bitsLeft = 0;
        int outIndex = 0;

        foreach (char c in cleaned)
        {
            int val = Alphabet.IndexOf(c);
            if (val < 0)
                throw new FormatException($"Invalid Base32 character '{c}'.");

            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                output[outIndex++] = (byte)((buffer >> (bitsLeft - 8)) & 0xFF);
                bitsLeft -= 8;
            }
        }

        return output;
    }
}
