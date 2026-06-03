# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

A .NET 9 console application (`antivirus`). Currently at the default template stage — `Program.cs` contains only `Console.WriteLine("Hello, World!")`.

## Commands

```powershell
# Build
dotnet build

# Run
dotnet run

# Build release
dotnet build -c Release

# Run tests (if added)
dotnet test
```

## Architecture

Single-project console app targeting `net9.0` with nullable reference types and implicit usings enabled. No external NuGet dependencies yet.
