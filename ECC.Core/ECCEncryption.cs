using System;
using System.Security.Cryptography;
//using ECC.Core;

namespace ECC.Core
{
    public class ECCEncryption
    {
        public static (byte[] ciphertext, byte[] publicKey) Encrypt(byte[] data, ECDiffieHellmanPublicKey receiverPublicKey)
        {
            using var senderEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

            byte[] senderPublicKey = senderEcdh.ExportSubjectPublicKeyInfo();
            byte[] sharedKey = senderEcdh.DeriveKeyMaterial(receiverPublicKey);

            using var aes = Aes.Create();
            aes.Key = sharedKey;
            aes.GenerateIV();

            using var encryptor = aes.CreateEncryptor();
            byte[] cipher = encryptor.TransformFinalBlock(data, 0, data.Length);

            byte[] result = new byte[aes.IV.Length + cipher.Length];
            Buffer.BlockCopy(aes.IV, 0, result, 0, aes.IV.Length);
            Buffer.BlockCopy(cipher, 0, result, aes.IV.Length, cipher.Length);

            return (result, senderPublicKey);
        }

        public static byte[] Decrypt(byte[] encryptedData, byte[] senderPublicKey, ECDiffieHellman receiver)
        {
            using var senderPub = ECDiffieHellman.Create();
            senderPub.ImportSubjectPublicKeyInfo(senderPublicKey, out _);

            byte[] sharedKey = receiver.DeriveKeyMaterial(senderPub.PublicKey);

            using var aes = Aes.Create();
            aes.Key = sharedKey;

            byte[] iv = new byte[aes.BlockSize / 8];
            byte[] cipher = new byte[encryptedData.Length - iv.Length];

            Buffer.BlockCopy(encryptedData, 0, iv, 0, iv.Length);
            Buffer.BlockCopy(encryptedData, iv.Length, cipher, 0, cipher.Length);

            aes.IV = iv;

            using var decryptor = aes.CreateDecryptor();
            return decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
        }
    }
}
