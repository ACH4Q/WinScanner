using System;

namespace WinScanner
{
    internal static class RunModePrompt
    {
        public static bool ResolveUseInternet(CliOptions opts)
        {
            if (opts.UseInternet == true)
                return true;
            if (opts.UseInternet == false)
                return false;
            if (opts.Quiet)
                return false;

            string? env = Environment.GetEnvironmentVariable("WINSCANNER_INTERNET");
            if (!string.IsNullOrWhiteSpace(env))
            {
                if (env is "1" or "true" or "yes" or "y")
                    return true;
                if (env is "0" or "false" or "no" or "n")
                    return false;
            }

            if (!Console.IsInputRedirected && Environment.UserInteractive)
                return AskInteractive();

            return false;
        }

        private static bool AskInteractive()
        {
            Console.WriteLine();
            Console.WriteLine("  How do you want to run WinScanner?");
            Console.WriteLine("  [1] With internet    - download latest CISA threat list, then scan");
            Console.WriteLine("  [2] Without internet - scan using local vulns.json only");
            Console.WriteLine();
            Console.Write("  Enter 1 or 2 (default 2): ");
            string? line = Console.ReadLine()?.Trim();
            if (line == "1" || line.Equals("y", StringComparison.OrdinalIgnoreCase)
                || line.Equals("yes", StringComparison.OrdinalIgnoreCase)
                || line.Contains("internet", StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }
    }
}
