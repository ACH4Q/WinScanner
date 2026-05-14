using System;
using System.Collections.Generic;
using Microsoft.Win32;
using WinScanner.Models;

namespace WinScanner
{
    public class WindowsAuditor
    {
        public List<InstalledApp> ScanInstalledSoftware()
        {
            List<InstalledApp> foundApps = new List<InstalledApp>();
            string[] registryPaths =
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };
            foreach (string path in registryPaths)
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(path))
                {
                    if (key == null)
                        continue;
                    foreach (string subkeyName in key.GetSubKeyNames())
                    {
                        using (RegistryKey subkey = key.OpenSubKey(subkeyName))
                        {
                            if (subkey == null)
                                continue;
                            string name = subkey.GetValue("DisplayName") as string;
                            string version = subkey.GetValue("DisplayVersion") as string;
                            if (!string.IsNullOrEmpty(name))
                            {
                                foundApps.Add(new InstalledApp 
                                { 
                                    Name = name, 
                                    Version = version ?? "Unknown" 
                                });
                            }
                        }
                    }
                }
            }
            return foundApps;
        }
        public void AuditOSHardening()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("\n[+] Running OS Hardening Audit...");
            Console.ResetColor();
            try
            {
                System.Diagnostics.Process proc = new System.Diagnostics.Process();
                proc.StartInfo.FileName = "net.exe";
                proc.StartInfo.Arguments = "user Guest";
                proc.StartInfo.RedirectStandardOutput = true;
                proc.StartInfo.UseShellExecute = false;
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                if (output.Contains("Account active               Yes"))
                {
                    Console.WriteLine("[!] ALERT: Guest Account is ENABLED.");
                } else
                {
                    Console.WriteLine("[OK] Guest Account is disabled.");
                }
            } catch
            {
                Console.WriteLine("[-] Could not audit Guest account (Run as Admin).");
            }
        }
    }
}