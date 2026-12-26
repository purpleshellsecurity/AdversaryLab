# Run from the repository root after building the Linux VM and storage modules.
$ErrorActionPreference = 'Stop'

# Load only the two input helpers. Do not run the interactive Azure deployment.
$parseErrors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path './adversary_lab_deploy.ps1').Path, [ref]$null, [ref]$parseErrors
)
if ($parseErrors) { throw ($parseErrors -join [Environment]::NewLine) }
foreach ($node in $tree.EndBlock.Statements) {
    if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in 'Assert-LabResourceName', 'Read-LabSshPublicKey') {
        . ([scriptblock]::Create($node.Extent.Text))
    }
}

function Assert-Rejected {
    param([scriptblock]$Action, [string]$Expected)
    try { & $Action } catch {
        if ($_.Exception.Message -like $Expected) { return }
        throw
    }
    throw "Input accepted unexpectedly. Expected $Expected"
}

Assert-LabResourceName -Prefix 'adversarylab'
Assert-LabResourceName -Prefix 'Lab42' -Suffix 'ab12'
Assert-LabResourceName -Prefix ('a' * 51)
Assert-Rejected { Assert-LabResourceName -Prefix 'my-lab' } 'NamePrefix must*'
Assert-Rejected { Assert-LabResourceName -Prefix '' } 'NamePrefix must*'
Assert-Rejected { Assert-LabResourceName -Prefix 'lab' -Suffix 'a_b' } 'ResourceSuffix must*'
Assert-Rejected { Assert-LabResourceName -Prefix ('a' * 52) } '*55 characters*'

$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $dir
try {
    foreach ($type in 'ed25519','rsa') {
        $path = Join-Path $dir $type
        ssh-keygen -q -t $type -N ([guid]::NewGuid().ToString()) -C 'test-comment' -f $path
        if ($LASTEXITCODE -ne 0) { throw 'Test key generation failed.' }
        $key = Read-LabSshPublicKey -Path "$path.pub"
        if ("$key test-comment" -cne (Get-Content -LiteralPath "$path.pub" -Raw).Trim()) {
            throw 'The public key was changed or the comment was retained.'
        }
        Assert-Rejected { Read-LabSshPublicKey -Path $path } 'Provide the path*'
    }
    $bad = Join-Path $dir 'invalid.pub'
    Set-Content -LiteralPath $bad -Value "$key`n$key"
    Assert-Rejected { Read-LabSshPublicKey -Path $bad } 'Expected one*'
    Set-Content -LiteralPath $bad -Value 'ssh-ed25519 AAAA'
    Assert-Rejected { Read-LabSshPublicKey -Path $bad } 'OpenSSH rejected*'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}

$linux = Get-Content ./modules/linux_vm.json -Raw | ConvertFrom-Json
$vmProfile = ($linux.resources | Where-Object type -eq 'Microsoft.Compute/virtualMachines').properties.osProfile
if ($vmProfile.adminPassword -or !$vmProfile.linuxConfiguration.disablePasswordAuthentication -or
    $vmProfile.linuxConfiguration.ssh.publicKeys[0].keyData -ne "[parameters('linuxSshPublicKey')]") {
    throw 'Ubuntu must use SSH public key authentication only.'
}
$storage = Get-Content ./modules/storage.json -Raw | ConvertFrom-Json
$acl = ($storage.resources | Where-Object type -eq 'Microsoft.Storage/storageAccounts').properties.networkAcls
if ($acl.defaultAction -ne 'Deny' -or $acl.bypass -ne 'AzureServices' -or $acl.ipRules.Count -or $acl.virtualNetworkRules.Count) {
    throw 'Unexpected flow log storage firewall configuration.'
}

# The malformed-key test intentionally leaves ssh-keygen with a nonzero exit
# code. Report the assertions' outcome to the Actions PowerShell wrapper.
Write-Output 'Deployment input, SSH profile and storage firewall checks passed.'
exit 0
