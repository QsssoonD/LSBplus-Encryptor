using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Security.Cryptography;
using System.Text;
using System.Linq;

public class ImageCrypto
{
    // 生成随机口令
    public static byte[] GeneratePassword()
    {
        byte[] pwd = new byte[16];
        using (var rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(pwd);
        }
        if (pwd.All(b => b == 0))
            throw new CryptographicException("生成随机口令失败：全零数据");
        return pwd;
    }

    // AES加密
    private static byte[] AesEncrypt(byte[] data, byte[] key)
    {
        using (var aes = Aes.Create())
        {
            aes.Key = SHA256.Create().ComputeHash(key);
            aes.Mode = CipherMode.CBC;
            aes.GenerateIV();
            using (var ms = new System.IO.MemoryStream())
            {
                ms.Write(aes.IV, 0, aes.IV.Length);
                using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(data, 0, data.Length);
                    cs.FlushFinalBlock();
                }
                return ms.ToArray();
            }
        }
    }

    // AES解密
    private static byte[] AesDecrypt(byte[] data, byte[] key)
    {
        if (data.Length < 16)
            throw new ArgumentException("数据长度不足以包含 IV");
        using (var aes = Aes.Create())
        {
            aes.Key = SHA256.Create().ComputeHash(key);
            aes.Mode = CipherMode.CBC;
            byte[] iv = data.Take(16).ToArray();
            aes.IV = iv;
            using (var ms = new System.IO.MemoryStream())
            using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write))
            {
                cs.Write(data, 16, data.Length - 16);
                cs.FlushFinalBlock();
                byte[] result = ms.ToArray();
                Array.Clear(key, 0, key.Length);
                Array.Clear(iv, 0, iv.Length);
                return result;
            }
        }
    }

    // 图像转字节数组
    private static byte[] ImageToByteArray(Bitmap img)
    {
        if (img == null)
            throw new ArgumentNullException(nameof(img), "输入图片不能为空");
        using (var ms = new System.IO.MemoryStream())
        {
            img.Save(ms, ImageFormat.Png);
            return ms.ToArray();
        }
    }

    // 字节数组转图像
    private static Bitmap ByteArrayToImage(byte[] data)
    {
        if (data == null || data.Length == 0)
            throw new ArgumentException("解密数据为空或无效");
        try
        {
            using (var ms = new System.IO.MemoryStream(data))
            {
                Bitmap bmp = new Bitmap(ms);
                if (bmp.Width <= 0 || bmp.Height <= 0)
                    throw new Exception("生成图片尺寸无效");
                return bmp;
            }
        }
        catch (Exception ex)
        {
            throw new Exception($"无法从字节数组创建图片：{ex.Message}");
        }
    }

    // 获取图片通道数
    private static int GetChannelCount(PixelFormat format)
    {
        return format switch
        {
            PixelFormat.Format24bppRgb => 3,
            PixelFormat.Format32bppRgb or PixelFormat.Format32bppArgb => 4,
            _ => throw new ArgumentException($"不支持的像素格式：{format}，仅支持 24 位 RGB 或 32 位 RGBA")
        };
    }

    // 嵌入位数据
    private static void EmbedBits(Bitmap img, int[] positions, int[] bits)
    {
        if (positions.Length != bits.Length)
            throw new ArgumentException("位置和位数据长度不匹配");

        PixelFormat format = img.PixelFormat;
        int channels = GetChannelCount(format);
        BitmapData data = img.LockBits(new Rectangle(0, 0, img.Width, img.Height), ImageLockMode.ReadWrite, format);
        unsafe
        {
            byte* ptr = (byte*)data.Scan0;
            for (int i = 0; i < positions.Length; i++)
            {
                int pos = positions[i];
                if (pos < 0 || pos >= img.Width * img.Height * channels)
                    continue;
                int xCoord = (pos / channels) % img.Width;
                int yCoord = (pos / channels) / img.Width;
                int channel = pos % channels;
                int offset = yCoord * data.Stride + xCoord * channels + channel;
                ptr[offset] = (byte)((ptr[offset] & ~1) | bits[i]);
            }
        }
        img.UnlockBits(data);
    }

    // 提取位数据
    private static int[] ExtractBits(Bitmap img, int[] positions)
    {
        int[] bits = new int[positions.Length];
        PixelFormat format = img.PixelFormat;
        int channels = GetChannelCount(format);
        BitmapData data = img.LockBits(new Rectangle(0, 0, img.Width, img.Height), ImageLockMode.ReadOnly, format);
        unsafe
        {
            byte* ptr = (byte*)data.Scan0;
            for (int i = 0; i < positions.Length; i++)
            {
                int pos = positions[i];
                if (pos < 0 || pos >= img.Width * img.Height * channels)
                {
                    bits[i] = 0;
                    continue;
                }
                int xCoord = (pos / channels) % img.Width;
                int yCoord = (pos / channels) / img.Width;
                int channel = pos % channels;
                int offset = yCoord * data.Stride + xCoord * channels + channel;
                bits[i] = ptr[offset] & 1;
            }
        }
        img.UnlockBits(data);
        return bits;
    }

    // 显示进度条
    private static void ShowProgressBar(double progress)
    {
        int barLength = 10;
        int filled = (int)(progress * barLength);
        int percentage = (int)(progress * 100);
        Console.Write($"\r进度:[{(filled > 0 ? new string('=', filled) : "")}{new string(' ', barLength - filled)}] {percentage}%");
    }

    // 加密并隐藏两张图片
    public static (Bitmap, byte[], byte[]) EncryptImages(Bitmap host, Bitmap secret1, Bitmap secret2)
    {
        if (host.PixelFormat != PixelFormat.Format24bppRgb && host.PixelFormat != PixelFormat.Format32bppRgb && host.PixelFormat != PixelFormat.Format32bppArgb)
            throw new ArgumentException("宿主图片必须为 24 位 RGB 或 32 位 RGBA 格式 PNG");
        if (secret1.PixelFormat != PixelFormat.Format24bppRgb && secret1.PixelFormat != PixelFormat.Format32bppRgb && secret1.PixelFormat != PixelFormat.Format32bppArgb)
            throw new ArgumentException("第一张隐藏图片必须为 24 位 RGB 或 32 位 RGBA 格式 PNG");
        if (secret2.PixelFormat != PixelFormat.Format24bppRgb && secret2.PixelFormat != PixelFormat.Format32bppRgb && secret2.PixelFormat != PixelFormat.Format32bppArgb)
            throw new ArgumentException("第二张隐藏图片必须为 24 位 RGB 或 32 位 RGBA 格式 PNG");

        byte[] pwd1 = GeneratePassword();
        byte[] pwd2 = GeneratePassword();
        if (pwd1.SequenceEqual(pwd2))
            throw new CryptographicException("生成的两组口令相同，请重试");
        byte[] metadataKey = GeneratePassword();

        byte[] encSecret1 = AesEncrypt(ImageToByteArray(secret1), pwd1);
        byte[] encSecret2 = AesEncrypt(ImageToByteArray(secret2), pwd2);

        if (encSecret1.Length > 1024 * 1024 || encSecret2.Length > 1024 * 1024)
            throw new Exception("单张隐藏图片加密后大小不得超过 1MB");

        Bitmap result = new Bitmap(host);
        int width = result.Width, height = result.Height;
        int channels = GetChannelCount(result.PixelFormat);
        int totalBits = width * height * channels;

        byte[] metadata = BitConverter.GetBytes(encSecret1.Length).Concat(BitConverter.GetBytes(encSecret2.Length)).ToArray();
        byte[] encMetadata = AesEncrypt(metadata, metadataKey);
        int metadataBitLength = encMetadata.Length * 8;

        if (totalBits < (encSecret1.Length + encSecret2.Length) * 8 + metadataBitLength + 32 + 128)
            throw new Exception("宿主图片容量不足");

        // 计算总嵌入位数
        long totalEmbedBits = 128 + 32 + metadataBitLength + (encSecret1.Length + encSecret2.Length) * 8;
        long embeddedBits = 0;

        // 嵌入元数据密钥（128 位）
        int[] keyPositions = new int[128];
        int[] keyBits = new int[128];
        for (int i = 0; i < 128; i++)
        {
            keyPositions[i] = i;
            keyBits[i] = (metadataKey[i / 8] >> (7 - i % 8)) & 1;
        }
        EmbedBits(result, keyPositions, keyBits);
        embeddedBits += 128;
        ShowProgressBar((double)embeddedBits / totalEmbedBits);
        Array.Clear(metadataKey, 0, metadataKey.Length);

        // 嵌入元数据长度（32 位）
        byte[] metadataLength = BitConverter.GetBytes(encMetadata.Length);
        int[] metaLengthPositions = new int[32];
        int[] metaLengthBits = new int[32];
        for (int i = 0; i < 32; i++)
        {
            metaLengthPositions[i] = i + 128;
            metaLengthBits[i] = (metadataLength[i / 8] >> (7 - i % 8)) & 1;
        }
        EmbedBits(result, metaLengthPositions, metaLengthBits);
        embeddedBits += 32;
        ShowProgressBar((double)embeddedBits / totalEmbedBits);

        // 嵌入加密元数据
        int[] metaPositions = new int[metadataBitLength];
        int[] metaBits = new int[metadataBitLength];
        for (int i = 0; i < metadataBitLength; i++)
        {
            metaPositions[i] = i + 128 + 32;
            metaBits[i] = (encMetadata[i / 8] >> (7 - i % 8)) & 1;
        }
        EmbedBits(result, metaPositions, metaBits);
        embeddedBits += metadataBitLength;
        ShowProgressBar((double)embeddedBits / totalEmbedBits);
        Array.Clear(encMetadata, 0, encMetadata.Length);

        // 嵌入隐藏图片数据（分块处理）
        int totalDataBits = (encSecret1.Length + encSecret2.Length) * 8;
        int blockSize = 1024 * 1024;
        int offset = metadataBitLength + 128 + 32;
        for (int start = 0; start < totalDataBits; start += blockSize)
        {
            int currentBlockSize = Math.Min(blockSize, totalDataBits - start);
            int[] blockPositions = new int[currentBlockSize];
            int[] blockBits = new int[currentBlockSize];
            for (int i = 0; i < currentBlockSize; i++)
            {
                int idx = start + i;
                blockPositions[i] = offset + idx;
                if (idx < encSecret1.Length * 8)
                    blockBits[i] = (encSecret1[idx / 8] >> (7 - idx % 8)) & 1;
                else
                    blockBits[i] = (encSecret2[(idx - encSecret1.Length * 8) / 8] >> (7 - (idx - encSecret1.Length * 8) % 8)) & 1;
            }
            EmbedBits(result, blockPositions, blockBits);
            embeddedBits += currentBlockSize;
            ShowProgressBar((double)embeddedBits / totalEmbedBits);
        }

        Console.WriteLine("\n加密完成");
        byte[] pwd1Copy = pwd1.ToArray();
        byte[] pwd2Copy = pwd2.ToArray();
        Array.Clear(pwd1, 0, pwd1.Length);
        Array.Clear(pwd2, 0, pwd2.Length);
        return (result, pwd1Copy, pwd2Copy);
    }

    // 解密并提取图片（自动尝试两张图片，无缓存）
    public static (Bitmap, int) DecryptImage(Bitmap encryptedHost, byte[] pwd)
    {
        int width = encryptedHost.Width, height = encryptedHost.Height;
        int channels = GetChannelCount(encryptedHost.PixelFormat);

        // 提取元数据长度（32 位）
        int[] metaLengthPositions = new int[32];
        for (int i = 0; i < 32; i++)
            metaLengthPositions[i] = i + 128;
        int[] metaLengthBits = ExtractBits(encryptedHost, metaLengthPositions);
        byte[] metadataLength = new byte[4];
        for (int i = 0; i < 32; i++)
            metadataLength[i / 8] |= (byte)(metaLengthBits[i] << (7 - i % 8));
        int encMetadataLength = BitConverter.ToInt32(metadataLength, 0);

        if (encMetadataLength <= 0 || encMetadataLength > 64 || encMetadataLength * 8 + 128 + 32 > width * height * channels)
            throw new Exception("加密图片格式错误或数据损坏");

        // 计算总提取位数（假设尝试图片1）
        long totalExtractBits = 128 + 32 + encMetadataLength * 8;
        long extractedBits = 32;
        ShowProgressBar((double)extractedBits / totalExtractBits);

        // 尝试解密图片1
        Bitmap decryptedImage = null;
        int successfulImageIndex = 0;
        try
        {
            // 提取元数据密钥（128 位）
            int[] keyPositions = new int[128];
            for (int i = 0; i < 128; i++)
                keyPositions[i] = i;
            int[] keyBits = ExtractBits(encryptedHost, keyPositions);
            byte[] metadataKey = new byte[16];
            for (int i = 0; i < 128; i++)
                metadataKey[i / 8] |= (byte)(keyBits[i] << (7 - i % 8));
            extractedBits += 128;
            ShowProgressBar((double)extractedBits / totalExtractBits);

            // 提取加密元数据
            int[] metaPositions = new int[encMetadataLength * 8];
            for (int i = 0; i < encMetadataLength * 8; i++)
                metaPositions[i] = i + 128 + 32;
            int[] metaBits = ExtractBits(encryptedHost, metaPositions);
            byte[] encMetadata = new byte[encMetadataLength];
            for (int i = 0; i < encMetadataLength * 8; i++)
                encMetadata[i / 8] |= (byte)(metaBits[i] << (7 - i % 8));
            extractedBits += encMetadataLength * 8;
            ShowProgressBar((double)extractedBits / totalExtractBits);

            byte[] metadata = AesDecrypt(encMetadata, metadataKey);
            Array.Clear(metadataKey, 0, metadataKey.Length);
            Array.Clear(encMetadata, 0, encMetadata.Length);

            if (metadata.Length < 8)
                throw new Exception("元数据长度不足");

            int len1 = BitConverter.ToInt32(metadata, 0);
            int len2 = BitConverter.ToInt32(metadata, 4);

            if (len1 <= 0 || len2 <= 0)
                throw new Exception("元数据中的图片长度无效");

            // 更新总提取位数（包括图片1数据）
            totalExtractBits += len1 * 8;

            // 提取图片1数据
            int dataOffset = encMetadataLength * 8 + 128 + 32;
            int[] dataPositions = new int[len1 * 8];
            for (int i = 0; i < len1 * 8; i++)
                dataPositions[i] = dataOffset + i;
            int[] dataBits = ExtractBits(encryptedHost, dataPositions);
            byte[] encData = new byte[len1];
            for (int i = 0; i < len1 * 8; i++)
                encData[i / 8] |= (byte)(dataBits[i] << (7 - i % 8));
            extractedBits += len1 * 8;
            ShowProgressBar((double)extractedBits / totalExtractBits);

            byte[] decryptedData = AesDecrypt(encData, pwd);
            decryptedImage = ByteArrayToImage(decryptedData);
            successfulImageIndex = 1;
            Array.Clear(encData, 0, encData.Length);
            Array.Clear(decryptedData, 0, decryptedData.Length);
        }
        catch
        {
            // 尝试解密图片2
            try
            {
                // 重新提取元数据密钥（128 位）
                int[] keyPositions2 = new int[128];
                for (int i = 0; i < 128; i++)
                    keyPositions2[i] = i;
                int[] keyBits2 = ExtractBits(encryptedHost, keyPositions2);
                byte[] metadataKey2 = new byte[16];
                for (int i = 0; i < 128; i++)
                    metadataKey2[i / 8] |= (byte)(keyBits2[i] << (7 - i % 8));
                extractedBits = 32 + 128; // 重置进度
                ShowProgressBar((double)extractedBits / totalExtractBits);

                // 重新提取加密元数据
                int[] metaPositions2 = new int[encMetadataLength * 8];
                for (int i = 0; i < encMetadataLength * 8; i++)
                    metaPositions2[i] = i + 128 + 32;
                int[] metaBits2 = ExtractBits(encryptedHost, metaPositions2);
                byte[] encMetadata2 = new byte[encMetadataLength];
                for (int i = 0; i < encMetadataLength * 8; i++)
                    encMetadata2[i / 8] |= (byte)(metaBits2[i] << (7 - i % 8));
                extractedBits += encMetadataLength * 8;
                ShowProgressBar((double)extractedBits / totalExtractBits);

                byte[] metadata2 = AesDecrypt(encMetadata2, metadataKey2);
                Array.Clear(metadataKey2, 0, metadataKey2.Length);
                Array.Clear(encMetadata2, 0, encMetadata2.Length);

                if (metadata2.Length < 8)
                    throw new Exception("元数据长度不足");

                int len1 = BitConverter.ToInt32(metadata2, 0);
                int len2 = BitConverter.ToInt32(metadata2, 4);

                if (len1 <= 0 || len2 <= 0)
                    throw new Exception("元数据中的图片长度无效");

                // 更新总提取位数（包括图片2数据）
                totalExtractBits = 128 + 32 + encMetadataLength * 8 + len2 * 8;

                // 提取图片2数据
                int dataOffset2 = encMetadataLength * 8 + 128 + 32 + len1 * 8;
                int[] dataPositions2 = new int[len2 * 8];
                for (int i = 0; i < len2 * 8; i++)
                    dataPositions2[i] = dataOffset2 + i;
                int[] dataBits2 = ExtractBits(encryptedHost, dataPositions2);
                byte[] encData2 = new byte[len2];
                for (int i = 0; i < len2 * 8; i++)
                    encData2[i / 8] |= (byte)(dataBits2[i] << (7 - i % 8));
                extractedBits += len2 * 8;
                ShowProgressBar((double)extractedBits / totalExtractBits);

                byte[] decryptedData2 = AesDecrypt(encData2, pwd);
                decryptedImage = ByteArrayToImage(decryptedData2);
                successfulImageIndex = 2;
                Array.Clear(encData2, 0, encData2.Length);
                Array.Clear(decryptedData2, 0, decryptedData2.Length);
            }
            catch
            {
                throw new Exception("解密失败：口令无效，无法解密任何图片");
            }
        }

        Console.WriteLine($"\n解密完成，成功解密图片{successfulImageIndex}");
        return (decryptedImage, successfulImageIndex);
    }
}