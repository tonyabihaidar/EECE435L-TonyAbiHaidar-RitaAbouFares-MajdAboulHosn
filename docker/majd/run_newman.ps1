<#
Run one folder of the Sprint 2 Postman collection with Newman (Postman's command-line runner)
against the Docker stack - Majd Aboul Hosn.

    .\docker\majd\run_newman.ps1 -Folder "00 Setup"
    .\docker\majd\run_newman.ps1 -Folder "Service 7 - Vulnerabilities - status codes"
    .\docker\majd\run_newman.ps1 -Folder "Identity stopped - 503" -StopIdentity

The administrator password is read from docker/majd/majd-admin.env and passed to Newman
directly; it is never printed. Tokens produced by the setup folder are kept in a temporary
environment file outside the repository and reused by the later folders.
#>
param([Parameter(Mandatory)] [string] $Folder, [switch] $StopIdentity, [switch] $NoSummary)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$repo = Resolve-Path (Join-Path $here '..\..')
$collection = Join-Path $repo 'postman\majd-sprint2.postman_collection.json'
$state = Join-Path $env:TEMP 'majd-sprint2-newman-environment.json'
if (-not (Test-Path $state)) { Copy-Item (Join-Path $repo 'postman\majd-sprint2-docker.postman_environment.json') $state }
$admin = @{}
Get-Content (Join-Path $here 'majd-admin.env') | Where-Object { $_ -match '^[A-Z_]+=' } | ForEach-Object {
    $k, $v = $_ -split '=', 2; $admin[$k] = $v }

if ($StopIdentity) { Write-Host '$ docker stop majd-identity' -ForegroundColor DarkYellow; docker stop majd-identity | Out-Host }
try {
    $arguments = @('--yes', 'newman@6', 'run', $collection, '--folder', $Folder, '-e', $state, '--export-environment', $state,
                   '--env-var', "admin_password=$($admin['ADMIN_PASSWORD'])", '--env-var', "admin_identifier=$($admin['ADMIN_USERNAME'])",
                   '--timeout-request', '15000', '--color', 'off', '--disable-unicode')
    if ($NoSummary) { $arguments += @('--reporter-cli-no-summary') }
    $env:NODE_NO_WARNINGS = '1'
    $ErrorActionPreference = 'Continue'   # Node writes notices to stderr; they are not failures
    & npx @arguments 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch 'npm (notice|warn)|DeprecationWarning|node\.exe :|^At line|CategoryInfo|FullyQualifiedErrorId|^\s*\+ ' }
}
finally {
    if ($StopIdentity) {
        Write-Host '$ docker start majd-identity' -ForegroundColor DarkYellow; docker start majd-identity | Out-Host
    }
}
