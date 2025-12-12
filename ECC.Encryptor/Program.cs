using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using ECC.Core;

class Program
{
    static void Main()
    {
        try
        {
            byte[] receiverPubKey = File.ReadAllBytes("receiver_public.key");

            using var receiver = ECDiffieHellman.Create();
            receiver.ImportSubjectPublicKeyInfo(receiverPubKey, out _);

            Console.Write("Digite a mensagem: ");
            string? message = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(message))
            {
                Console.WriteLine("Nenhuma mensagem digitada. Encerrando.");
                return;
            }

            byte[] data = Encoding.UTF8.GetBytes(message);

            var (ciphertext, ephemeralPub) = ECCEncryption.Encrypt(data, receiver.PublicKey);

            File.WriteAllBytes("ciphertext.bin", ciphertext);
            File.WriteAllBytes("ephemeral_pub.key", ephemeralPub);

            Console.WriteLine("\n✅ Mensagem criptografada com sucesso!");
        }
        catch (FileNotFoundException ex)
        {
            Console.WriteLine($"\nERRO: Arquivo não encontrado - {ex.FileName}. Verifique se a chave pública existe.");
        }
    }
}
