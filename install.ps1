# PriceHawk — setup venv and install dependencies
$ErrorActionPreference = "Stop"
$root = Split-Path $MyInvocation.MyCommand.Path

Write-Host "Setting up PriceHawk..."

python -m venv "$root\.venv"
& "$root\.venv\Scripts\pip.exe" install -r "$root\requirements.txt" --quiet

Write-Host "Done. Run with:"
Write-Host "  $root\.venv\Scripts\python.exe $root\price_hawk.py <url> [options]"
