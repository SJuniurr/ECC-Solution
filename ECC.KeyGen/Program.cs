using System;
using System.IO;
using System.Security.Cryptography;

class Program
{
    static void Main()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        File.WriteAllBytes("receiver_private.key", ecdh.ExportECPrivateKey());
        File.WriteAllBytes("receiver_public.key", ecdh.ExportSubjectPublicKeyInfo());

        Console.WriteLine("✅ Chaves geradas com sucesso:");
        Console.WriteLine("- receiver_private.key");
        Console.WriteLine("- receiver_public.key");
    }
}
