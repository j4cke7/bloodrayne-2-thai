[CmdletBinding()]
param(
    [ValidateSet('Install','Uninstall','Status')][string]$Action = 'Status',
    [string]$GameRoot,
    [string]$Documents = [Environment]::GetFolderPath('MyDocuments')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$maximumAssetBytes = 1073741824
$Game = @{Title='BloodRayne 2: Terminal Cut'; Process='rayne2'; AppId='1373550'; Build='9936193'; AnyLocation=$true}
# Shared installer steps. The game part sets $Game (Title, Process, AppId, Build, AnyLocation), $GameRoot and $maximumAssetBytes.
function Assert-Hash($Value) {
    if ($Value -isnot [string] -or $Value -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid SHA-256 format.' }
}
function Assert-PositiveInteger($Value, [long]$Maximum) {
    if (($Value -isnot [int] -and $Value -isnot [long]) -or $Value -le 0 -or $Value -gt $Maximum) {
        throw 'Manifest resource bound/type violation.'
    }
}
function Assert-TrueBoolean($Value) {
    if ($Value -isnot [bool] -or $Value -cne $true) { throw 'Runtime attestation requires exact true booleans.' }
}
function Assert-Keys($Object, [string[]]$Keys) {
    if ($null -eq $Object -or $Object -isnot [pscustomobject]) { throw 'Invalid object type.' }
    $actual = @($Object.PSObject.Properties.Name)
    if ($actual.Count -ne $Keys.Count) { throw 'Unsupported object properties.' }
    foreach ($key in $Keys) { if ($actual -cnotcontains $key) { throw "Missing exact property: $key" } }
}
function Read-Json([string]$Path) {
    if ((Get-Item -LiteralPath $Path).Length -gt 1048576) { throw 'JSON resource bound exceeded.' }
    $raw = [IO.File]::ReadAllText($Path)
    # ConvertFrom-Json silently keeps the last of duplicate property names, so they are refused first.
    $sets = New-Object 'Collections.Generic.Stack[object]'
    foreach ($token in [regex]::Matches($raw, '"(?:[^"\\]|\\.)*"|[{}]')) {
        if ($token.Value -eq '{') { $sets.Push((New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase))) }
        elseif ($token.Value -eq '}') { if ($sets.Count -eq 0) { throw 'Invalid JSON nesting.' }; $null = $sets.Pop() }
        elseif ($raw.Substring($token.Index + $token.Length).TrimStart().StartsWith(':')) {
            $name = $token.Value | ConvertFrom-Json
            if ($sets.Count -eq 0 -or !$sets.Peek().Add([string]$name)) { throw 'Duplicate JSON property.' }
        }
    }
    return ($raw | ConvertFrom-Json)
}
function Assert-Identity($Identity) {
    Assert-Keys $Identity @('sha256','size')
    Assert-Hash $Identity.sha256
    Assert-PositiveInteger $Identity.size $maximumAssetBytes
}
function Read-PinnedList([string]$Json) {
    # Assign before @(): PowerShell 5.1 emits a parsed JSON array as one object, so @(ConvertFrom-Json '[]') has one element.
    $list = ConvertFrom-Json $Json
    return ,@($list)
}
function ConvertTo-Map($Object) {
    $map = @{}
    foreach ($property in $Object.PSObject.Properties) { $map[$property.Name] = $property.Value }
    return $map
}
# A new release always installs over an earlier one of the same mod, and its Uninstall removes any of them (user 2026-10-29).
# A package names the earlier releases it knows (ui/shipped_releases.json at build time). What is installed counts as ours
# only when its own evidence matches the current release or exactly one of those; anything else is refused unchanged.
function Find-OwnRelease($Releases, [string]$Key, [string]$Value) {
    $found = @(@($Releases) | Where-Object { $_.$Key -ceq $Value })
    if ($found.Count -eq 1) { return $found[0] }
    return $null
}
function Assert-OwnedFolder([string]$Directory, [hashtable]$Members, [string[]]$Extra = @(), [bool]$Partial = $false) {
    # The folder holds exactly a release's files (name to SHA-256) plus the files its installer writes itself; Partial allows
    # missing ones (an interrupted copy or removal).
    Assert-SafePath $Directory
    $items = @(Get-ChildItem -Force -LiteralPath $Directory)
    foreach ($item in $items) {
        Assert-SafePath $item.FullName
        if ($item.PSIsContainer -or (!$Members.ContainsKey($item.Name) -and @($Extra) -cnotcontains $item.Name)) { throw "Owned folder holds a file this mod did not write: $($item.FullName). Nothing was changed." }
        if ($Members.ContainsKey($item.Name) -and (Get-Sha $item.FullName) -cne $Members[$item.Name]) { throw "Changed file refused: $($item.Name) differs from the release that installed it. Nothing was changed." }
    }
    if (!$Partial -and $items.Count -ne $Members.Count + @($Extra).Count) { throw "Owned folder $Directory has missing files; it is left unchanged." }
}
function Assert-Previous($Previous, [string]$PinnedJson) {
    $pinned = Read-PinnedList $PinnedJson
    $Previous = @($Previous)
    if ($Previous.Count -ne $pinned.Count) { throw 'Unsupported previous output identity.' }
    for ($i = 0; $i -lt $pinned.Count; $i++) {
        if ($Previous[$i].sha256 -cne $pinned[$i].sha256 -or $Previous[$i].size -ne $pinned[$i].size) { throw 'Unsupported previous output identity.' }
    }
}
function Assert-SafePath([string]$Path) {
    $itemPath = [IO.Path]::GetFullPath($Path)
    while ($itemPath) {
        $pathItem = Get-Item -Force -LiteralPath $itemPath -ErrorAction SilentlyContinue
        if ($pathItem -and ($pathItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse point refused: $itemPath"
        }
        $parent = [IO.Path]::GetDirectoryName($itemPath)
        if ($parent -eq $itemPath) { break }
        $itemPath = $parent
    }
}
function Assert-Contained([string]$Root, [string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if (!$full.StartsWith($Root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Path escape refused.' }
    Assert-SafePath $full
    return $full
}
function Get-Sha([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose(); $stream.Dispose() }
}
function Get-BytesSha([byte[]]$Bytes) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hasher.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose() }
}
function Assert-File([string]$Path, $Identity) {
    Assert-SafePath $Path
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -ne $Identity.size -or (Get-Sha $Path) -cne $Identity.sha256) {
        throw "File missing or corrupt: $Path"
    }
}
function Assert-GameStopped {
    foreach ($gameProcess in @(Get-Process -Name $Game.Process -ErrorAction SilentlyContinue)) {
        # Elevated processes hide their path, so an unknown path counts as this game.
        if ($Game.AnyLocation -or !$gameProcess.Path -or [IO.Path]::GetDirectoryName($gameProcess.Path) -eq $GameRoot) {
            throw "Close $($Game.Title) before changing files."
        }
    }
}
function Find-SteamGame {
    $roots = @()
    foreach ($key in @('HKCU:\Software\Valve\Steam','HKLM:\SOFTWARE\WOW6432Node\Valve\Steam')) {
        $entry = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if ($entry) { foreach ($property in @('SteamPath','InstallPath')) { if ($entry.PSObject.Properties.Name -contains $property) { $roots += $entry.$property } } }
    }
    $libraries = @($roots)
    foreach ($root in $roots) {
        $file = Join-Path $root 'steamapps\libraryfolders.vdf'
        if (Test-Path -LiteralPath $file) { foreach ($match in [regex]::Matches([IO.File]::ReadAllText($file), '"path"\s+"([^"]+)"')) { $libraries += $match.Groups[1].Value.Replace('\\','\') } }
    }
    $games = @()
    foreach ($library in @($libraries | Select-Object -Unique)) {
        $file = Join-Path $library ('steamapps\appmanifest_' + $Game.AppId + '.acf')
        if (Test-Path -LiteralPath $file) {
            $match = [regex]::Match([IO.File]::ReadAllText($file), '"installdir"\s+"([^"]+)"')
            if ($match.Success) { $games += Join-Path (Join-Path $library 'steamapps\common') $match.Groups[1].Value }
        }
    }
    if ($games.Count -eq 1) { return $games[0] }
    # Install.cmd and Uninstall.cmd set THAI_MOD_PICK, so a player picks the folder instead of typing a PowerShell command;
    # a direct or scripted run keeps the error and never waits on a dialog.
    if ($env:THAI_MOD_PICK -eq '1') {
        $picked = Resolve-PickedPath (Select-GameFolder @(Get-GameGuesses $libraries $games))
        if ($picked) { return $picked }
    }
    throw "Cannot identify one Steam installation. Pass -GameRoot with the $($Game.Title) folder (Steam > Manage > Browse local files)."
}
function Get-GameGuesses([string[]]$Libraries, [string[]]$Found) {
    # Steam's own answers first, then any steamapps\common folder holding the game's exe (a missing or stale appmanifest).
    $guesses = @($Found)
    foreach ($library in @($Libraries)) {
        $common = Join-Path $library 'steamapps\common'
        foreach ($folder in @(Get-ChildItem -LiteralPath $common -Directory -ErrorAction SilentlyContinue)) {
            if (Test-Path -LiteralPath (Join-Path $folder.FullName ($Game.Process + '.exe'))) { $guesses += $folder.FullName }
        }
    }
    return @($guesses | Where-Object { $_ } | Select-Object -Unique)
}
function Resolve-PickedPath([string]$Text) {
    # A pasted path may carry quotes or name the exe itself.
    if (!$Text) { return $null }
    $path = $Text.Trim().Trim('"').Trim()
    if (!$path) { return $null }
    if (Test-Path -LiteralPath $path -PathType Leaf) { $path = [IO.Path]::GetDirectoryName($path) }
    if ($path.Length -gt 3) { $path = $path.TrimEnd('\') }
    return $path
}
function Select-GameFolder([string[]]$Guesses) {
    # User 2026-10-28: the folder tree alone was hard to use; a box to paste a path, prefilled with the best guess.
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "$($Game.Title) Thai mod: game folder"
    $form.ClientSize = New-Object System.Drawing.Size(600, 170)
    $form.FormBorderStyle = 'FixedDialog'; $form.MaximizeBox = $false; $form.MinimizeBox = $false
    $form.StartPosition = 'CenterScreen'; $form.TopMost = $true
    $help = New-Object System.Windows.Forms.Label
    $help.Text = "Paste or type the $($Game.Title) folder, or click Browse.`nIn Steam: right-click the game > Manage > Browse local files, then copy the address bar."
    $help.SetBounds(12, 10, 576, 36)
    $box = New-Object System.Windows.Forms.ComboBox
    $box.DropDownStyle = 'DropDown'; $box.SetBounds(12, 52, 480, 24)
    foreach ($guess in @($Guesses)) { [void]$box.Items.Add($guess) }
    if (@($Guesses).Count -gt 0) { $box.Text = @($Guesses)[0] }
    $browse = New-Object System.Windows.Forms.Button
    $browse.Text = 'Browse...'; $browse.SetBounds(500, 51, 88, 26)
    $status = New-Object System.Windows.Forms.Label
    $status.SetBounds(12, 84, 576, 20)
    $update = {
        $path = Resolve-PickedPath $box.Text
        if ($path -and (Test-Path -LiteralPath (Join-Path $path ($Game.Process + '.exe')))) { $status.ForeColor = 'DarkGreen'; $status.Text = "Found $($Game.Process).exe in this folder." }
        else { $status.ForeColor = 'DarkRed'; $status.Text = "$($Game.Process).exe is not in this folder." }
    }
    $box.add_TextChanged($update); $box.add_SelectedIndexChanged($update)
    $browse.add_Click({
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = "Select the $($Game.Title) game folder."
        $dialog.ShowNewFolderButton = $false
        $start = Resolve-PickedPath $box.Text
        if ($start -and (Test-Path -LiteralPath $start -PathType Container)) { $dialog.SelectedPath = $start }
        try { if ($dialog.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) { $box.Text = $dialog.SelectedPath } } finally { $dialog.Dispose() }
    })
    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = 'OK'; $ok.SetBounds(412, 128, 84, 28); $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = 'Cancel'; $cancel.SetBounds(504, 128, 84, 28); $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.AcceptButton = $ok; $form.CancelButton = $cancel
    $form.Controls.AddRange(@($help, $box, $browse, $status, $ok, $cancel))
    & $update
    try { if ($form.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $box.Text } } finally { $form.Dispose() }
    return $null
}
function Read-SteamBuild {
    # User decision 2026-10-26: the Steam build label only warns. File hashes decide what may be patched.
    $library = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($GameRoot))
    $label = $null
    if ($library) {
        $acf = Join-Path $library ('appmanifest_' + $Game.AppId + '.acf')
        Assert-SafePath $acf
        if (Test-Path -LiteralPath $acf -PathType Leaf) {
            if ((Get-Item -LiteralPath $acf).Length -gt 1048576) { throw 'Steam app manifest bound exceeded.' }
            $text = [IO.File]::ReadAllText($acf)
            $apps = [regex]::Matches($text, '"appid"\s+"([^"\r\n]+)"')
            if ($apps.Count -ne 1 -or $apps[0].Groups[1].Value -cne $Game.AppId) { throw 'Steam app mismatch.' }
            $builds = [regex]::Matches($text, '"buildid"\s+"([^"\r\n]+)"')
            if ($builds.Count -eq 1) { $label = $builds[0].Groups[1].Value }
        }
    }
    if ($label -cne $Game.Build) {
        $seen = if ($label) { "Steam reports build $label" } else { 'Steam build is unknown' }
        Write-Warning "$seen, not the tested build $($Game.Build). Continuing with file hash checks."
    }
    return [pscustomobject]@{Label = $label; Changed = ($null -ne $label -and $label -cne $Game.Build)}
}
# The mod is one language archive in the game folder and, when $Exe.Patch, a checked byte patch of the game's exe. Install copies
# the archive and patches the exe only when it is the Steam build the patch was read from (or an earlier release's exe,
# $ExePrevious, which it undoes to that build first); Uninstall puts every patched byte back,
# checks the exe is that Steam build again, and removes the archive. An archive that replaces a stock file ($Archive.Original)
# goes in only over that file, which Install keeps beside it (name + $Archive.Backup, which the game never mounts); Uninstall puts
# it back and checks its SHA-256 and size. An earlier release's archive (by SHA-256 and size, ui/shipped_releases.json)
# counts as this mod's file: Install replaces it, Uninstall removes it. Any other archive with that name or any other exe is
# refused, so nothing is changed. Steam's "Verify integrity of game files" also restores the exe and a replaced archive, but it
# leaves a new archive and the backup behind.
$Archive = @{Name='W32ITSND.POD'; Sha='f93b95b4d94d9b48483c637a48418499104b719b632e2749098776bc84f6edcc'; Size=2278988; Original=''; OriginalSize=0; Backup='.thai-original'; Test=$false}
$Previous = Read-PinnedList '[{"sha256":"05e4e416d5c8e387191bf3b93fa64328f242af15a75f99ac088635a547ae95f6","size":2279959},{"sha256":"ff82af6f1fd32cffdd195296ca4df80eb9d86d793ea295bf871859d5111235f7","size":2279959},{"sha256":"eab93e70135494528105733117c714f227e389a19c2676c24cd771fddd18dc5d","size":2278912},{"sha256":"232226648d3cdb2b078217ab76d7c5f53ea4076ac02eb1dbef5a4dcee579d833","size":2278547}]'
$Exe = @{Patch=$true; Name='rayne2.exe'; Original='eae3925a344668500f3533ebec146376c8b1bbdb168ed2c3b1d4decb0abf0952'; Patched='0f7bfd3fd2bdbdf50ac0ff9e4dab4f24fe154a39a69428c829931da561abf5e1'; Size=3974656}
$Changes = Read-PinnedList '[{"offset":560,"original":"9e942d00","new":"e0942d00"},{"offset":936497,"original":"e8ba7c0800","new":"e86a4e1f00"},{"offset":936574,"original":"e86d7c0800","new":"e83d4e1f00"},{"offset":2988192,"original":"00000000000000000000000000000000000000000000000000","new":"a14843f005894424046a02e89070e9ff5931c0a3d09ef005c3"},{"offset":2988224,"original":"00000000000000000000000000000000000000","new":"8b442404a3d09ef005ff75e4e86f70e9ff59c3"},{"offset":3165240,"original":"4974616c69616e6f","new":"5468616900000000"},{"offset":3039896,"original":"4974616c69616e6f","new":"5468616900000000"},{"offset":551776,"original":"be69000000","new":"be65000000"},{"offset":3928084,"original":"00008841000050410000a04100005041","new":"0000a041000078410000bc4100007841"},{"offset":3928104,"original":"00003041000010410000604100001041","new":"00006041000038410000904100003841"},{"offset":3928348,"original":"c2b8323e35fa0e3e5077563e35fa0e3e","new":"3946713eac874d3e64828a3eac874d3e"},{"offset":2678417,"original":"db0544f17b00","new":"db0540f17b00"},{"offset":2678423,"original":"dc3580036e00","new":"dc3588036e00"},{"offset":2678441,"original":"dc0d58007000","new":"dc0d60557100"},{"offset":3227488,"original":"000000a09999e13f","new":"ec51b81e85ebdd3f"}]'
# The exe an earlier release of ours left, each by its patched SHA-256 with its own changes: Install undoes that patch back
# to the Steam build (checked) before writing this one, and Uninstall undoes it too. Any other exe is refused.
$ExePrevious = Read-PinnedList '[{"sha256":"312633ddfaccb90df501f19be9e06ea1bcc425d7c64ae190a5e8e48e709af8f2","changes":[{"new":"e0942d00","offset":560,"original":"9e942d00"},{"new":"e86a4e1f00","offset":936497,"original":"e8ba7c0800"},{"new":"e83d4e1f00","offset":936574,"original":"e86d7c0800"},{"new":"a14843f005894424046a02e89070e9ff5931c0a3d09ef005c3","offset":2988192,"original":"00000000000000000000000000000000000000000000000000"},{"new":"8b442404a3d09ef005ff75e4e86f70e9ff59c3","offset":2988224,"original":"00000000000000000000000000000000000000"},{"new":"5468616900000000","offset":3165240,"original":"4974616c69616e6f"},{"new":"5468616900000000","offset":3039896,"original":"4974616c69616e6f"},{"new":"be65000000","offset":551776,"original":"be69000000"}]}]'
# The game reads its language from one line of its settings file under the player's Documents. Install sets it to the slot
# the archive fills and keeps the earlier line beside the archive; Uninstall puts that line back if it still names the slot.
# A settings file the game has not written yet (never started) is left alone: the player chooses the slot once. The file is
# read and written as Latin-1 with its own line ends, so every other byte stays as it was. A settings step that fails is
# reported and never undoes the installed files.
$Settings = @{File='BloodRayne2/settings/rayne2.ini'; Section='game'; Key='language'; Language='IT'}
$Latin1 = [Text.Encoding]::GetEncoding(28591)

function Read-Setting([string]$Path) {
    $text = $Latin1.GetString([IO.File]::ReadAllBytes($Path))
    $newline = if ($text.Contains("`r`n") -or !$text.Contains("`n")) { "`r`n" } else { "`n" }
    $lines = [Collections.Generic.List[string]]($text -split "`r?`n")
    $found = $false; $inside = $false; $at = -1; $end = $lines.Count; $value = $null
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i].Trim()
        if ($line -match '^\[(.*)\]$') {
            if ($inside) { $end = $i; break }
            if ($Matches[1] -eq $Settings.Section) { $found = $true; $inside = $true }
        } elseif ($inside -and $line -match ('^' + [regex]::Escape($Settings.Key) + '\s*=(.*)$')) { $at = $i; $value = $Matches[1].Trim() }
    }
    return @{Lines=$lines; At=$at; Value=$value; Section=$found; End=$end; Newline=$newline}
}

function Write-Setting([string]$Path, [string]$Line) {
    # $Line: the whole line to stand for the key, or '' to remove it
    $read = Read-Setting $Path
    $lines = $read.Lines
    if (!$Line) { if ($read.At -ge 0) { $lines.RemoveAt($read.At) } }
    elseif ($read.At -ge 0) { $lines[$read.At] = $Line }
    elseif ($read.Section) { $end = $read.End; while ($end -gt 0 -and !$lines[$end - 1].Trim()) { $end-- }; $lines.Insert($end, $Line) }
    else { $lines.Add('[' + $Settings.Section + ']'); $lines.Add($Line); $lines.Add('') }
    [IO.File]::WriteAllBytes($Path, $Latin1.GetBytes($lines -join $read.Newline))
}

function Set-Language([string]$Marker) {
    if (!$Settings.File) { return '' }
    try {
        $path = Join-Path $Documents $Settings.File
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { return " Start the game once and choose its $($Settings.Language) language: it has no settings file yet." }
        $read = Read-Setting $path
        if ($read.Value -ceq $Settings.Language) { return '' }
        $old = if ($read.At -ge 0) { $read.Lines[$read.At] } else { '' }
        if (!(Test-Path -LiteralPath $Marker)) { [IO.File]::WriteAllBytes($Marker, $Latin1.GetBytes($old)) }
        Write-Setting $path ($Settings.Key + '=' + $Settings.Language)
        return " The game's language is now $($Settings.Language) (was '$($read.Value)')."
    } catch { return " Could not set the game's language ($($_.Exception.Message)); choose it in the options menu." }
}

function Reset-Language([string]$Marker) {
    if (!$Settings.File) { return '' }
    try {
        $path = Join-Path $Documents $Settings.File
        $slot = (Test-Path -LiteralPath $path -PathType Leaf) -and (Read-Setting $path).Value -ceq $Settings.Language
        if (!(Test-Path -LiteralPath $Marker -PathType Leaf)) {
            if ($slot) { return " The game's language is still $($Settings.Language), now without Thai: choose another in the options menu." }
            return ''
        }
        $before = $Latin1.GetString([IO.File]::ReadAllBytes($Marker))
        $note = ''
        if ($slot) { Write-Setting $path $before; $note = " The game's language line is back to '$before'." }
        Remove-Item -LiteralPath $Marker -Force
        return $note
    } catch { return " Could not put the game's language back ($($_.Exception.Message)); choose it in the options menu." }
}

function Convert-Hex([string]$Hex) {
    $bytes = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16) }
    return ,$bytes
}

function Set-Changes([byte[]]$Data, [string]$From, [string]$To, $List = $Changes) {
    foreach ($change in $List) {
        $expect = Convert-Hex $change.$From
        $write = Convert-Hex $change.$To
        for ($i = 0; $i -lt $expect.Length; $i++) {
            if ($Data[$change.offset + $i] -ne $expect[$i]) { throw "$($Exe.Name) does not hold the bytes this patch expects. Nothing was changed." }
        }
        $write.CopyTo($Data, [int]$change.offset)
    }
}

function Write-Checked([string]$Path, [byte[]]$Data, [string]$Sha) {
    if ((Get-BytesSha $Data) -cne $Sha) { throw "The patched $($Exe.Name) failed its hash check. Nothing was changed." }
    [IO.File]::WriteAllBytes($Path + '.thai-install', $Data)
    if ((Get-Sha ($Path + '.thai-install')) -cne $Sha) {
        Remove-Item -LiteralPath ($Path + '.thai-install') -Force
        throw "The written $($Exe.Name) failed its hash check. Nothing was changed."
    }
}

try {
    if ($Archive.Test) { Write-Warning 'TEST PACKAGE: for the in-game check only, not a release.' }
    Assert-SafePath $PSScriptRoot
    $source = Join-Path $PSScriptRoot $Archive.Name
    $identity = [pscustomobject]@{sha256=$Archive.Sha; size=$Archive.Size}
    Assert-File $source $identity
    if (!$GameRoot) { $GameRoot = Find-SteamGame }
    $GameRoot = [IO.Path]::GetFullPath($GameRoot).TrimEnd([char[]]@('\','/'))
    Assert-SafePath $GameRoot
    $null = Read-SteamBuild
    $target = Assert-Contained $GameRoot (Join-Path $GameRoot $Archive.Name)
    $exePath = Assert-Contained $GameRoot (Join-Path $GameRoot $Exe.Name)
    $marker = Assert-Contained $GameRoot (Join-Path $GameRoot ($Archive.Name + '.language'))
    $backup = Assert-Contained $GameRoot (Join-Path $GameRoot ($Archive.Name + $Archive.Backup))
    # A folder at a name this mod writes would take the staged file inside it (Move-Item), so it is refused before anything.
    $folder = @($target, $backup) | Where-Object { Test-Path -LiteralPath $_ -PathType Container } | Select-Object -First 1
    $present = Test-Path -LiteralPath $target -PathType Leaf
    $size = if ($present) { (Get-Item -LiteralPath $target).Length } else { -1 }
    $digest = if ($present) { Get-Sha $target } else { '' }
    $ours = $present -and $size -eq $Archive.Size -and $digest -ceq $Archive.Sha
    $earlier = $false
    if ($present -and !$ours) { foreach ($old in $Previous) { if ($old.size -eq $size -and $old.sha256 -ceq $digest) { $earlier = $true } } }
    $replaces = [bool]$Archive.Original
    $stock = $replaces -and $present -and $size -eq $Archive.OriginalSize -and $digest -ceq $Archive.Original
    $saved = $replaces -and (Test-Path -LiteralPath $backup -PathType Leaf)
    $savedGood = $saved -and (Get-Item -LiteralPath $backup).Length -eq $Archive.OriginalSize -and (Get-Sha $backup) -ceq $Archive.Original
    $exeState = 'none'
    if ($Exe.Patch) {
        $exeSha = if (Test-Path -LiteralPath $exePath -PathType Leaf) { Get-Sha $exePath } else { '' }
        $exeState = if ($exeSha -ceq $Exe.Patched) { 'patched' } elseif ($exeSha -ceq $Exe.Original) { 'original' } else { 'unknown' }
        foreach ($old in $ExePrevious) { if ($exeState -eq 'unknown' -and $old.sha256 -ceq $exeSha) { $exeState = 'earlier'; $exeEarlier = $old } }
    }
    $exeDone = $exeState -in 'none','patched'
    if ($Action -eq 'Status') {
        # The same states Install and Uninstall refuse below are named first, so Status never says installed when they would refuse.
        $state = if ($folder) { "$folder is a folder, not a file" }
            elseif ($exeState -eq 'unknown') { "$($Exe.Name) is not the Steam build this mod patches" }
            elseif ($present -and !$ours -and !$earlier -and !$stock) { "a different file has the name $($Archive.Name)" }
            elseif ($saved -and !$savedGood) { "$($Archive.Name + $Archive.Backup) is not the Steam file" }
            elseif ($replaces -and !$stock -and !$saved -and $present) { "this mod's $($Archive.Name) is in the game folder but the Steam one has no backup ($($Archive.Name + $Archive.Backup)); verify the game files in Steam" }
            elseif ($replaces -and !$stock -and !$saved) { "$($Archive.Name) is missing; verify the game files in Steam" }
            elseif ($replaces -and !$present) { "$($Archive.Name) is missing beside its Steam backup $($Archive.Name + $Archive.Backup); Install puts Thai back, Uninstall puts the Steam file back" }
            elseif ($stock -and $saved) { "not installed: the Steam $($Archive.Name) is back (a Steam verify) beside its backup; Install puts Thai back, Uninstall removes the backup" }
            elseif ($earlier -or $exeState -eq 'earlier') { 'an earlier release is installed; Install updates it' }
            elseif ($ours -and $exeDone) { 'installed' }
            elseif ($ours -or $exeState -eq 'patched') { 'partly installed; Install completes it' }
            else { 'not installed' }
        Write-Output "$($Game.Title) Thai: $state ($GameRoot)"
        exit 0
    }
    Assert-GameStopped
    if ($folder) { throw "$folder is a folder, not a file; move it out of the game folder. Nothing was changed." }
    if ($exeState -eq 'unknown') { throw "$($Exe.Name) is not the Steam build this mod was made for (sha256 $($Exe.Original)) or that build patched by it; verify the game files in Steam. Nothing was changed." }
    if ($present -and !$ours -and !$earlier -and !$stock) { throw "$($Archive.Name) in the game folder is not this mod's file. Nothing was changed." }
    if ($saved -and !$savedGood) { throw "$($Archive.Name + $Archive.Backup) is not the Steam $($Archive.Name); verify the game files in Steam and delete it. Nothing was changed." }
    if ($replaces -and !$stock -and !$savedGood) { throw "The Steam $($Archive.Name) is not in the game folder and this mod has no backup of it; verify the game files in Steam. Nothing was changed." }
    if ($Action -eq 'Install') {
        # Every file is staged and hash-checked before any takes its name, so a failed copy changes nothing.
        try {
            if (!$ours) {
                Copy-Item -LiteralPath $source -Destination ($target + '.thai-install') -Force
                if ((Get-Sha ($target + '.thai-install')) -cne $Archive.Sha) { throw 'The copy failed its hash check. Nothing was changed.' }
            }
            if ($stock -and !$saved) {
                Copy-Item -LiteralPath $target -Destination ($backup + '.thai-install') -Force
                if ((Get-Sha ($backup + '.thai-install')) -cne $Archive.Original) { throw 'The backup copy failed its hash check. Nothing was changed.' }
            }
            if ($exeState -in 'original','earlier') {
                $data = [IO.File]::ReadAllBytes($exePath)
                if ($exeState -eq 'earlier') {
                    Set-Changes $data 'new' 'original' $exeEarlier.changes
                    if ((Get-BytesSha $data) -cne $Exe.Original) { throw "Undoing the earlier release's patch did not give the Steam $($Exe.Name). Nothing was changed." }
                }
                Set-Changes $data 'original' 'new'
                Write-Checked $exePath $data $Exe.Patched
            }
        } catch {
            foreach ($stage in @($target, $backup, $exePath)) { Remove-Item -LiteralPath ($stage + '.thai-install') -Force -ErrorAction SilentlyContinue }
            throw
        }
        try {
            if ($stock -and !$saved) { Move-Item -LiteralPath ($backup + '.thai-install') -Destination $backup }
            if ($present -and !$ours) { [IO.File]::Replace($target + '.thai-install', $target, [NullString]::Value) }
            elseif (!$ours) { Move-Item -LiteralPath ($target + '.thai-install') -Destination $target }
        } catch {
            foreach ($stage in @($target, $backup, $exePath)) { Remove-Item -LiteralPath ($stage + '.thai-install') -Force -ErrorAction SilentlyContinue }
            throw
        }
        if ($exeState -in 'original','earlier') { [IO.File]::Replace($exePath + '.thai-install', $exePath, [NullString]::Value) }
        Assert-File $target $identity
        if ($replaces) { Assert-File $backup ([pscustomobject]@{sha256=$Archive.Original; size=$Archive.OriginalSize}) }
        if ($Exe.Patch -and (Get-Sha $exePath) -cne $Exe.Patched) { throw "$($Exe.Name) is not the patched build after Install." }
        $language = Set-Language $marker
        $what = if ($replaces) { "Installed $($Archive.Name) over the Steam one, kept as $($Archive.Name + $Archive.Backup)" } else { "Installed $($Archive.Name)" }
        if ($Exe.Patch) { $what += " and patched $($Exe.Name)" }
        Write-Output "$what in $GameRoot.$language"
    } else {
        if ($exeState -in 'patched','earlier') {
            $data = [IO.File]::ReadAllBytes($exePath)
            if ($exeState -eq 'earlier') { Set-Changes $data 'new' 'original' $exeEarlier.changes } else { Set-Changes $data 'new' 'original' }
            Write-Checked $exePath $data $Exe.Original
            [IO.File]::Replace($exePath + '.thai-install', $exePath, [NullString]::Value)
        }
        $restored = $false; $cleared = $false
        if ($replaces) {
            if ($savedGood -and $present -and !$stock) { [IO.File]::Replace($backup, $target, [NullString]::Value); $restored = $true }
            elseif ($savedGood -and !$present) { Move-Item -LiteralPath $backup -Destination $target; $restored = $true }
            elseif ($savedGood) { Remove-Item -LiteralPath $backup -Force; $cleared = $true }
            Assert-File $target ([pscustomobject]@{sha256=$Archive.Original; size=$Archive.OriginalSize})
            if (Test-Path -LiteralPath $backup) { throw "Uninstall left $backup in place." }
        } else {
            if ($ours -or $earlier) { Remove-Item -LiteralPath $target -Force }
            if (Test-Path -LiteralPath $target) { throw "Uninstall left $target in place." }
        }
        if ($Exe.Patch -and (Get-Sha $exePath) -cne $Exe.Original) { throw "$($Exe.Name) is not the Steam build after Uninstall." }
        $language = Reset-Language $marker
        $what = if ($replaces) { "Put the Steam $($Archive.Name) back" } else { "Removed $($Archive.Name)" }
        if ($Exe.Patch) { $what += " and put the Steam $($Exe.Name) back" }
        if ($cleared -and $exeState -notin 'patched','earlier') { Write-Output "The Steam $($Archive.Name) was already back (a Steam verify); removed its backup $($Archive.Name + $Archive.Backup).$language" }
        elseif ($restored -or $cleared -or (!$replaces -and ($ours -or $earlier)) -or $exeState -in 'patched','earlier') { Write-Output "$what; the game's other files were not touched.$language" }
        else { Write-Output "This mod's files were not in the game folder; nothing was removed.$language" }
    }
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
