using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using ECC.Core;

class Program
{
    static void Main()
    {
        byte[] privKey = File.ReadAllBytes("receiver_private.key");

        using var receiver = ECDiffieHellman.Create();
        receiver.ImportECPrivateKey(privKey, out _);

        byte[] ciphertext = File.ReadAllBytes("ciphertext.bin");
        byte[] ephemeralPub = File.ReadAllBytes("ephemeral_pub.key");

        byte[] plaintext = ECCEncryption.Decrypt(ciphertext, ephemeralPub, receiver);

        Console.WriteLine("\n✅ Mensagem descriptografada:");
        Console.WriteLine(Encoding.UTF8.GetString(plaintext));
    }
}
