// Modified by sekiya-sato.
// Based on Sakana Code, licensed under Apache-2.0.
using System.Net;

namespace SakanaAuth;

internal static class Loopback
{
    public static WebApplication Create()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0));
        return builder.Build();
    }
}
