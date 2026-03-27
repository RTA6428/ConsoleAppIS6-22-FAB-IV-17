using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

class Program
{
    static void Main()
    {
        string CODE = "22221210311724";
        string LAST4 = "1724";
        int LEN = 164;
        int ITER = 90000;
        string PASS = "EncLab6_" + LAST4;
        string SALT_TEXT = "SALT_" + LAST4;
        int AMOUNT = 1000 + (1724 % 9000);

        Console.WriteLine($"Variant: {CODE}");
        Console.WriteLine($"LEN={LEN}, ITER={ITER}, PASS={PASS}, SALT={SALT_TEXT}, AMOUNT={AMOUNT}");
        Console.WriteLine();

        //Часть 1: Создание входного файла
        string msgFile = $"msg_{LAST4}.txt";
        string message = $"Variant: {CODE}\nTRANSFER {AMOUNT} TO ACCOUNT {LAST4}\n";
        message = message.PadRight(LEN, 'A'); //дополняем до LEN
        File.WriteAllText(msgFile, message, Encoding.ASCII);

        //Часть 2: PBKDF2 для ключей
        byte[] passBytes = Encoding.ASCII.GetBytes(PASS);
        byte[] saltBytes = Encoding.ASCII.GetBytes(SALT_TEXT);
        byte[] keyMaterial;
        using (var pbkdf2 = new Rfc2898DeriveBytes(passBytes, saltBytes, ITER, HashAlgorithmName.SHA256))
        {
            keyMaterial = pbkdf2.GetBytes(64); //64 байта
        }

        byte[] aesKey = new byte[32];
        byte[] macKey = new byte[32];
        Array.Copy(keyMaterial, 0, aesKey, 0, 32);
        Array.Copy(keyMaterial, 32, macKey, 0, 32);

        //IV детерминированно
        byte[] iv;
        using (SHA256 sha = SHA256.Create())
        {
            iv = sha.ComputeHash(Encoding.ASCII.GetBytes("IV_" + PASS));
        }
        byte[] iv16 = new byte[16];
        Array.Copy(iv, iv16, 16);

        Console.WriteLine("AES_KEY_HEX = " + ToHex(aesKey));
        Console.WriteLine("IV_HEX      = " + ToHex(iv16));
        Console.WriteLine("MAC_KEY_HEX = " + ToHex(macKey).Substring(0, 8) + "...");

        //Часть 3: Шифрование AES-CBC
        byte[] plain = Encoding.ASCII.GetBytes(message);
        byte[] cipher;
        using (var aes = Aes.Create())
        {
            aes.KeySize = 256;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = aesKey;
            aes.IV = iv16;
            using (var ms = new MemoryStream())
            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(plain, 0, plain.Length);
                cs.FlushFinalBlock();
                cipher = ms.ToArray();
            }
        }

        string cipherFile = $"cbc_{LAST4}.bin";
        File.WriteAllBytes(cipherFile, cipher);

        // ===== Часть 4: HMAC =====
        byte[] hmacTag = ComputeHmac(macKey, iv16, cipher);
        string tagFile = $"tag_{LAST4}.txt";
        File.WriteAllText(tagFile, ToHex(hmacTag));

        Console.WriteLine($"Cipher saved: {cipherFile}");
        Console.WriteLine($"HMAC saved: {tagFile}");
        Console.WriteLine("HMAC verify (original): " + HmacVerify(macKey, iv16, cipher, hmacTag));

        //Часть 5: Атака - подмена 1 байта
        byte[] tamperedCipher = (byte[])cipher.Clone();
        tamperedCipher[tamperedCipher.Length / 2] ^= 0x01; //меняем 1 байт

        bool tamperedValid = HmacVerify(macKey, iv16, tamperedCipher, hmacTag);
        Console.WriteLine("HMAC verify (tampered): " + tamperedValid);

        if (!tamperedValid)
        {
            Console.WriteLine("STOP: tampered — не расшифровываем");
        }
    }

    static byte[] ComputeHmac(byte[] macKey, byte[] iv, byte[] cipher)
    {
        using (var h = new HMACSHA256(macKey))
        {
            byte[] input = new byte[iv.Length + cipher.Length];
            Array.Copy(iv, 0, input, 0, iv.Length);
            Array.Copy(cipher, 0, input, iv.Length, cipher.Length);
            return h.ComputeHash(input);
        }
    }

    static bool HmacVerify(byte[] macKey, byte[] iv, byte[] cipher, byte[] tag)
    {
        byte[] computed = ComputeHmac(macKey, iv, cipher);
        return CryptographicOperations.FixedTimeEquals(computed, tag);
    }

    static string ToHex(byte[] data)
    {
        StringBuilder sb = new StringBuilder();
        foreach (byte b in data) sb.Append(b.ToString("X2"));
        return sb.ToString();
    }
}