namespace ServeAndProtect.Core;

public static class LocalApi
{
    public const int Port = 47831;
    public const string Prefix = "http://127.0.0.1:47831/";
    public const string CredentialCheckPath = "/v1/credential-check";
    public const string OverridePath = "/v1/credential-override";
    public const string HealthPath = "/health";
}
