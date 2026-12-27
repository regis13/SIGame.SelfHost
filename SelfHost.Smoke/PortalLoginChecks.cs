using SelfHost;

internal static class PortalLoginChecks
{
    private sealed class FixedTime(long seconds) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(seconds);
    }

    public static void Run()
    {
        // The same password, expiry and signature are in main_test.go of games-portal: change both together.
        const string password = "correct-horse-battery-staple", signature = "gh_qCJN79PPpPLtox_kk8pKCVeQ-jJq-KpvVmutUng4";
        const long expiry = 4102444800;
        void Check(bool ok, string label)
        {
            if (!ok) throw new Exception("FAIL: " + label);
            Console.WriteLine("PASS: " + label);
        }

        var login = new PortalLogin("games-portal", password, new FixedTime(expiry - 1));
        Check(login.IsValid($"{expiry}.{signature}"), "Portal cookie is accepted");
        Check(!new PortalLogin("games-portal", password, new FixedTime(expiry)).IsValid($"{expiry}.{signature}"), "Expired portal cookie is rejected");
        Check(!new PortalLogin("games-portal", password + "2", new FixedTime(0)).IsValid($"{expiry}.{signature}"), "A new password makes the portal cookie invalid");
        foreach (var value in new[] { null, "", ".", $"{expiry}", $"{expiry}.", $".{signature}", $"{expiry + 1}.{signature}", $"+{expiry}.{signature}",
                     $" {expiry}.{signature}", $"{expiry}.{signature}=", $"{expiry}.{signature}.", $"{expiry}.{signature[..^1]}", $"{expiry}.{signature[..^1]}є" })
            Check(!login.IsValid(value), $"Forged portal cookie is rejected: {value ?? "null"}");
    }
}
