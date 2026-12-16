// Modified by sekiya-sato.
// Based on Sakana Code, licensed under Apache-2.0.
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace SakanaAuth;

internal enum Provider { Sakana, ChatGpt, OpenWebUi }

internal sealed record LoginTokens(
    string ClientId, string Subject, string IdToken, string AccessToken, string RefreshToken,
    DateTimeOffset ExpiresAt, DateTimeOffset RefreshAfter);

internal sealed record Profile(string HostId, Provider? Active = null,
    string? SakanaKey = null, LoginTokens? ChatGpt = null, OpenWebUiSettings? OpenWebUi = null);

internal sealed record OpenWebUiSettings(Uri ApiBase, string ApiKey, string Model)
{
    public static Uri NormalizeApiBase(string input)
    {
        if (!Uri.TryCreate(input.Trim(), UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || uri.Host.Length == 0 ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0)
            throw new InvalidOperationException("Open WebUI の HTTP または HTTPS の URL を入力してください。");

        var path = uri.AbsolutePath.TrimEnd('/');
        if (!path.EndsWith("/openai", StringComparison.Ordinal))
            path += "/openai";
        return new UriBuilder(uri) { Path = path + "/" }.Uri;
    }
}

internal sealed class ProfileStore(string directory)
{
    private readonly string path = Path.Combine(directory, "credentials.dpapi");

    // Serialize refresh and profile updates across launcher processes. A rotated
    // refresh token and its new access token are always committed together.
    public async Task<T> EditAsync<T>(
        Func<Profile, Task<(Profile Updated, T Result)>> edit, CancellationToken cancellation)
    {
        Directory.CreateDirectory(directory);
        await using var held = await AcquireAsync(cancellation);
        var current = File.Exists(path) ? Read() : new Profile($"urn:uuid:{Guid.NewGuid()}");
        var (updated, result) = await edit(current);
        if (updated != current || !File.Exists(path))
            Write(updated);
        return result;
    }

    public Task<Profile> ReadAsync(CancellationToken cancellation) =>
        EditAsync(profile => Task.FromResult((profile, profile)), cancellation);

    private async Task<FileStream> AcquireAsync(CancellationToken cancellation)
    {
        for (int attempt = 0; ; attempt++)
        {
            cancellation.ThrowIfCancellationRequested();
            try
            {
                return File.Open(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException error) when ((error.HResult & 0xffff) is 32 or 33 && attempt < 350)
            {
                await Task.Delay(100, cancellation);
            }
        }
    }

    private Profile Read()
    {
        var clear = Dpapi.Transform(File.ReadAllBytes(path), encrypt: false);
        try
        {
            return JsonSerializer.Deserialize<Profile>(clear) ?? throw new InvalidDataException("認証情報を読み取れません。");
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private void Write(Profile profile)
    {
        var clear = JsonSerializer.SerializeToUtf8Bytes(profile);
        try
        {
            var encrypted = Dpapi.Transform(clear, encrypt: true);
            var temporary = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                using (var file = File.Open(temporary, FileMode.CreateNew))
                {
                    file.Write(encrypted);
                    file.Flush(flushToDisk: true);
                }
                File.Move(temporary, path, overwrite: true);
            }
            finally { File.Delete(temporary); }
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
}

internal static class Dpapi
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Blob
    {
        public int Length;
        public IntPtr Data;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob input, IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, int flags, out Blob output);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, int flags, out Blob output);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    public static byte[] Transform(byte[] bytes, bool encrypt)
    {
        const int uiForbidden = 1;
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var input = new Blob { Length = bytes.Length, Data = pinned.AddrOfPinnedObject() };
            bool success = encrypt
                ? CryptProtectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, uiForbidden, out var output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, uiForbidden, out output);
            if (!success)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows の認証情報を処理できません。");
            try
            {
                var result = new byte[output.Length];
                Marshal.Copy(output.Data, result, 0, result.Length);
                return result;
            }
            finally
            {
                if (!encrypt)
                    Marshal.Copy(new byte[output.Length], 0, output.Data, output.Length);
                LocalFree(output.Data);
            }
        }
        finally { pinned.Free(); }
    }
}
