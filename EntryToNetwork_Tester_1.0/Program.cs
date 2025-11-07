// TlsServer.cs
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

class CertPasswordManager
{
    private static readonly string PasswordFile = "pfx_pwd.bin";

    // Сохраняет пароль в зашифрованном виде (один раз)
    public static void SavePassword(string plainPassword)
    {
        byte[] data = Encoding.UTF8.GetBytes(plainPassword);
        byte[] encrypted = ProtectedData.Protect(
            data,
            null, // можно добавить "salt" байты, если хочешь
            DataProtectionScope.CurrentUser);

        File.WriteAllBytes(PasswordFile, encrypted);
        Console.WriteLine("🔐 Пароль сохранён (шифрованный).");
    }

    // Читает и расшифровывает пароль
    public static string LoadPassword()
    {
        if (!File.Exists(PasswordFile))
            throw new FileNotFoundException("Файл с паролем не найден.");

        byte[] encrypted = File.ReadAllBytes(PasswordFile);
        byte[] decrypted = ProtectedData.Unprotect(
            encrypted,
            null,
            DataProtectionScope.CurrentUser);

        return Encoding.UTF8.GetString(decrypted);
    }
}


class TlsServer
{
    private const int Port = 5001;
    private const string PfxName = "server.pfx";

    public static async Task Main()
    {

        string pfxPassword;
        try
        {
            pfxPassword = CertPasswordManager.LoadPassword();
        }
        catch
        {
            Console.Write("Введите новый пароль для сертификата: ");
            pfxPassword = Console.ReadLine();
            CertPasswordManager.SavePassword(pfxPassword);
        }

        string baseDir = AppContext.BaseDirectory;
        string pfxPath = Path.Combine(baseDir, PfxName);

        // 1) Генерация сертификата если его нет
        if (!File.Exists(pfxPath))
        {
            Console.WriteLine("🔐 Сертификат не найден — генерируем self-signed сертификат...");
            var cert = CreateSelfSignedCertificate("CN=localhost");
            var bytes = cert.Export(X509ContentType.Pfx, pfxPassword);
            File.WriteAllBytes(pfxPath, bytes);
            Console.WriteLine($"✅ Сертификат сгенерирован и сохранён: {pfxPath}");
        }

        // 2) Загрузка сертификата
        X509Certificate2 serverCert;
        try
        {
            serverCert = new X509Certificate2(pfxPath, pfxPassword, X509KeyStorageFlags.MachineKeySet);
        }
        catch (Exception ex)
        {
            Console.WriteLine("Ошибка при загрузке сертификата: " + ex);
            return;
        }

        var listener = new TcpListener(IPAddress.Loopback, Port); // Loopback для локального теста
        listener.Start();
        Console.WriteLine($"✅ TLS server started on {IPAddress.Loopback}:{Port}");

        while (true)
        {
            TcpClient client = null;
            try
            {
                client = await listener.AcceptTcpClientAsync();
                Console.WriteLine("🔗 Client connected");

                _ = Task.Run(async () =>
                {
                    using (client)
                    using (var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false))
                    {
                        try
                        {
                            try
                            {
                                await ssl.AuthenticateAsServerAsync(serverCert, clientCertificateRequired: false,
                                    enabledSslProtocols: System.Security.Authentication.SslProtocols.Tls12,
                                    checkCertificateRevocation: false);
                                Console.WriteLine("✅ TLS handshake complete!");
                            }
                            catch (Exception ex)
                            {
                                Console.WriteLine("❌ TLS handshake failed: " + ex);
                                return; // важно — иначе соединение зависнет
                            }

                            byte[] buffer = new byte[4096];
                            int bytes = await ssl.ReadAsync(buffer);
                            if (bytes == 0) return;
                            string message = Encoding.UTF8.GetString(buffer, 0, bytes);
                            Console.WriteLine($"📩 Received: {message}");

                            string reply = $"Server got: {message}";
                            byte[] replyBytes = Encoding.UTF8.GetBytes(reply);
                            await ssl.WriteAsync(replyBytes);
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine("Session error: " + ex.Message);
                        }
                    }
                });
            }
            catch (Exception ex)
            {
                Console.WriteLine("Listener error: " + ex.Message);
                client?.Close();
            }
        }
    }

    // Создаёт self-signed сертификат RSA 2048, с SAN=localhost
    private static X509Certificate2 CreateSelfSignedCertificate(string subjectName)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        // Добавляем SAN: localhost и 127.0.0.1 
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName("localhost");
        sanBuilder.AddIpAddress(System.Net.IPAddress.Loopback);
        req.CertificateExtensions.Add(sanBuilder.Build());

        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false)); // Server auth

        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        // Export & re-import to get a cert that contains the private key and is exportable
        var pfxBytes = cert.Export(X509ContentType.Pfx);
        return new X509Certificate2(pfxBytes, (string?)null, X509KeyStorageFlags.Exportable);
    }
}
