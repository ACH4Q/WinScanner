# WinScanner

**Project:** WinScanner
**Date:** Thursday 14 May 2026

## 1 What the project is

The goal is to build a small program for Windows that looks at what is installed on a machine and warns the user if any of those programs are known to have security problems (CVEs) Big companies use tools like Qualys or Nessus for this but those tools are very heavy and have many features I don't need This Verison is light local no internet required no UI Everything happens from the command line and the result is a JSON file Later that JSON could be read by a web portal but now the JSON file itself is the deliverable

## 2 What I did so Far
Before today the scanner was already working a little bit: it could read the list of installed programs from the Windows Registry and compare them to a small local database of vulnerable programs (`vulnsjson`) The problem was that the JSON output was rough and missing a lot of the fields the project requirements ask for

So today I focused on **fixing the shape of the output** I worked on three files:

### 2.1 `Modelscs`
This file describes the "kinds of data" the program uses I added more fields to `InstalledApp` so every program now also stores:
- its publisher (example: "Google LLC")
- where it is installed on disk
- its uninstall command
- the **exact registry path** where I found it 

I also cleaned up the `Finding` type A `Finding` is one warning in the report — for example: "WinRAR 620 is affected by CVE-2023-38831" It now has all the fields the requirements PDF asked for (CVE id severity remediation detection method evidence etc)

I also added a new type called `ConfigurationDriftCheck` This is for OS-level security checks (today only one: "Is the Guest account enabled?") Before this check only printed to the screen Now it also goes into the JSON + i will add extract things from me overhere

### 2.2 `WindowsAuditorcs`
This file is the "collector": it is the part of the code that reads things from the Windows system Today I changed it so that:
- it reads **three** registry locations instead of just two (so we also see programs installed for the current user only)
- for every program found it saves the **full registry path** as evidence
- it skips entries that are not real programs (system components Windows updates empty rows)

### 2.3 `Programcs`
This is the main file I changed the JSON output so it has a stable clear shape:

- `scanner`: name + version of our tool
- `metadata`: when the scan ran on which machine how long it took the options used
- `inventoryinstalledApps`: the full list of programs found
- `findings`: the CVE warnings
- `configurationDrift`: the OS-level checks (only Guest account for now)

Now when the program finishes the JSON file alone is enough to understand the scan — you can see what was scanned what was found and **how** it was found

## 3 C# things I learned today


### 3.1 The question mark `?` after a type
In C# you can write `string?` instead of just `string` The `?` means: "this variable is allowed to be empty (null)" Without the `?` the compiler will warn me if I try to leave it empty

Example from my code:
```csharp
public string? Publisher { get; set; }
public string? InstallLocation { get; set; }
```
Meaning: "Some installed programs don't have a publisher listed and that's normal — accept null"

This is a way to be honest about what data really exists Not every program in the registry has every field filled in

### 3.2 The `?` 
When I write:
```csharp
subkeyGetValue("Publisher")?ToString()
```
The `?` means: "only call `ToString()` if the thing on the left is not null If it IS null just give me null and don't crash" Very useful when reading the registry because almost any value can be missing

### 3.3 Properties with `{ get; set; }`
In C# you don't have to write a private field and a getter and a setter separately like in Java One line is enough:
```csharp
public string? Name { get; set; }
```
This is the same as having a private field plus a public getter and a public setter

### 3.4 `using var`
When I open something that needs to be closed (like a registry key) I write:
```csharp
using var key = rootOpenSubKey(path);
```
`using` makes sure the key is automatically closed when the function ends even if there is an error It is similar to `with` in Python

### 3.5 `var`
I don't always have to write the type `var threats = ` lets the compiler figure out the type by itself The variable is still strongly typed — it is just less to type

### 3.6 Anonymous objects
In `Programcs` I build the JSON output like this:
```csharp
var report = new
{
    schemaVersion = "02"
    scanner = new { name = "WinScanner" version = "020" }
    
};
```
This creates an object without first defining a class Very handy when I just want to shape a JSON output

### 3.7 Switch expressions
```csharp
return optsCommand switch
{
    "scan" => ScanRunnerRun(opts)
    _ => UsageError("Unknown command")
};
```
This is a shorter `switch` that returns a value The `_` means "everything else"

## 4 How the program runs step by step

1 The user types `WinScannerexe scan -o reportjson` in the terminal
2 The program reads `vulnsjson` which is a small local file I wrote myself containing some known-vulnerable programs
3 It opens the Windows Registry and lists every installed program
4 It runs a small Windows command (`net user Guest`) to check if the Guest account is on or off
5 For every installed program it checks: "Does the name contain something from my database?" If yes it creates a `Finding`
6 It writes everything (programs + findings + Guest check + timestamps) into one `reportjson`

Important: the program is **read-only** It never changes the system That is one of the safety rules in the project requirements

## 5 Things I am not happy with yet

I want to be honest about what is still weak in this version because I am going to fix these on the next days:

- **Matching is too simple** Right now if a program name contains a string from my database I count it as a match That can produce false positives 
- **Confidence score is hardcoded** to 50 for every finding 
- **No real CVE feed** The database is a handful of CVEs I added by hand 
- **No Windows patch detection yet** That comes Tomorrow using WMI 

## 6 Next Updates

- **-** I Need To Use WMI to list installed Windows updates (KBs) and read OS build / version / architecture
- **-** Real version comparison and a real confidence score (instead of always 50)
- **-** Expand `vulnsjson` with CVSS KEV flag exploit availability
- **-** Windows Task Scheduler instructions so the scanner runs every 4 hours plus the demo script for the submission

## 7 Example of the JSON output

```json
{
  "schemaVersion": "02"
  "scanner": { "name": "WinScanner" "version": "020" }
  "metadata": {
    "host": "DESKTOP-XYZ"
    "scanStartUtc": "2026-05-14T17:42:11Z"
    "findingsCount": 1
    "configurationDriftCount": 1
  }
  "inventory": {
    "installedApps": [
      {
        "name": "WinRAR 620 (64-bit)"
        "version": "6200"
        "publisher": "winrar GmbH"
        "registryPath": "HKLM\\SOFTWARE\\Microsoft\\\\Uninstall\\WinRAR archiver"
      }
    ]
  }
  "findings": [
    {
      "product": "WinRAR 620 (64-bit)"
      "installedVersion": "6200"
      "vulnerableVersion": "<= 622"
      "cveId": "CVE-2023-38831"
      "cvssRating": "CRITICAL"
      "detectionMethod": "Registry_Uninstall_NameSubstring"
      "confidenceScore": 50
      "evidenceCollected": "registryPath='HKLM\\'; displayName='WinRAR 620 (64-bit)'; matchedThreatName='WinRAR'"
    }
  ]
  "configurationDrift": [
    {
      "checkId": "GUEST_ACCOUNT_ENABLED"
      "status": "PASS"
      "evidenceCollected": "net user Guest line: \"Account active               No\""
      "remediationAction": "Disable the Guest account: 'net user Guest /active:no' (run elevated)"
    }
  ]
}

