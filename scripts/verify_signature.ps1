[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Publisher
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Publisher)) { throw 'Expected publisher is required' }
$signature = Get-AuthenticodeSignature -LiteralPath $Path
if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode') {
    throw "Invalid embedded Authenticode signature on $Path ($($signature.Status))"
}
if ($signature.SignerCertificate.Subject -cne $Publisher) {
    throw "Unexpected publisher on $Path"
}
if ($null -eq $signature.TimeStamperCertificate) { throw "Missing trusted timestamp on $Path" }
Write-Output "Verified $Path | $Publisher | $($signature.SignerCertificate.Thumbprint)"
