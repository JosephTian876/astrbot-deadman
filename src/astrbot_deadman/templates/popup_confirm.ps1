<#
.SYNOPSIS
    High-contrast topmost WPF pre-trigger confirmation dialog for astrbot-deadman.
.DESCRIPTION
    Displays a countdown window giving the owner a final opportunity to cancel
    or snooze an impending continuity archive release.
    Exit codes:
      0  = Cancelled by owner (or window closed / ESC)
      2  = Snoozed for 24 hours
      10 = Countdown expired (live trigger)
      20 = Countdown expired (dry-run simulation)
#>

param(
    [string]$Title = "Continuity Switch Countdown",
    [string]$Subtitle = "Confirm you are active to cancel automatic archive release.",
    [int]$Seconds = 120,
    [switch]$DryRun,
    [ValidateSet("zh", "en")]
    [string]$Lang = "zh"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Seconds -lt 1) {
    $Seconds = 1
}

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

function ConvertFrom-UnicodeEscapes {
    param([string]$Text)
    return [System.Text.RegularExpressions.Regex]::Unescape($Text)
}

if ($Lang -eq "en") {
    $BadgeText = if ($DryRun) {
        "DRY RUN | SIMULATION ONLY"
    } else {
        "ACTION REQUIRED | DEADMAN SWITCH"
    }
    $CountdownLabel = "TIME REMAINING"
    $CancelText = "I'm Here | Cancel Now"
    $SnoozeText = "Snooze 24 Hours"
    $FooterText = if ($DryRun) {
        "Dry-run mode active: repository visibility will NOT be changed."
    } else {
        "Click either button or press Esc before countdown ends to abort release."
    }
} else {
    $BadgeText = if ($DryRun) {
        ConvertFrom-UnicodeEscapes "\u6f14\u7ec3\u6a21\u5f0f \u00b7 \u4ec5\u6a21\u62df\u4e0d\u516c\u5f00\u4ed3\u5e93"
    } else {
        ConvertFrom-UnicodeEscapes "\u9700\u8981\u786e\u8ba4 \u00b7 \u8fde\u7eed\u6027\u4fdd\u62a4\u5f00\u5173"
    }
    $CountdownLabel = ConvertFrom-UnicodeEscapes "\u5269\u4f59\u786e\u8ba4\u65f6\u95f4"
    $CancelText = ConvertFrom-UnicodeEscapes "\u6211\u8fd8\u5728 \u00b7 \u7acb\u5373\u53d6\u6d88"
    $SnoozeText = ConvertFrom-UnicodeEscapes "\u5ef6\u540e 24 \u5c0f\u65f6"
    $FooterText = if ($DryRun) {
        ConvertFrom-UnicodeEscapes "\u5f53\u524d\u4e3a\u6f14\u7ec3\u6a21\u5f0f\uff1a\u5012\u8ba1\u65f6\u7ed3\u675f\u540e\u4e0d\u4f1a\u66f4\u6539 GitHub \u4ed3\u5e93\u53ef\u89c1\u6027\u3002"
    } else {
        ConvertFrom-UnicodeEscapes "\u5012\u8ba1\u65f6\u7ed3\u675f\u524d\u70b9\u51fb\u4efb\u610f\u6309\u94ae\u6216\u6309 Esc \u5373\u53ef\u7acb\u5373\u4e2d\u6b62\u81ea\u52a8\u516c\u5f00\u3002"
    }
}

$AccentHex = if ($DryRun) { "#3B82F6" } else { "#EF4444" }
$BadgeBgHex = if ($DryRun) { "#1E3A5F" } else { "#451A1A" }
$BadgeFgHex = if ($DryRun) { "#93C5FD" } else { "#FCA5A5" }

[xml]$Xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="AstrBot Deadman"
        Width="540"
        SizeToContent="Height"
        WindowStartupLocation="CenterScreen"
        ResizeMode="NoResize"
        Topmost="True"
        ShowInTaskbar="True"
        Background="#0F141B"
        Foreground="#F8FAFC"
        FontFamily="Segoe UI, Microsoft YaHei UI, sans-serif">
    <Border BorderBrush="$AccentHex" BorderThickness="2" CornerRadius="8" Background="#0F141B" Padding="24">
        <StackPanel>
            <Border Background="$BadgeBgHex" CornerRadius="4" Padding="10,5" HorizontalAlignment="Left" Margin="0,0,0,14">
                <TextBlock x:Name="BadgeBlock" Foreground="$BadgeFgHex" FontSize="12" FontWeight="SemiBold"/>
            </Border>

            <TextBlock x:Name="TitleBlock" FontSize="21" FontWeight="Bold" Foreground="#F8FAFC" TextWrapping="Wrap" Margin="0,0,0,8"/>
            <TextBlock x:Name="SubtitleBlock" FontSize="14" Foreground="#CBD5E1" TextWrapping="Wrap" LineHeight="21" Margin="0,0,0,20"/>

            <Border Background="#161E29" BorderBrush="#263244" BorderThickness="1" CornerRadius="6" Padding="18,14" Margin="0,0,0,20">
                <StackPanel>
                    <DockPanel Margin="0,0,0,8">
                        <TextBlock x:Name="CountdownCaption" DockPanel.Dock="Left" FontSize="12" FontWeight="SemiBold" Foreground="#94A3B8" VerticalAlignment="Center"/>
                        <TextBlock x:Name="TimerText" DockPanel.Dock="Right" FontFamily="Consolas, Courier New" FontSize="30" FontWeight="Bold" Foreground="$AccentHex" HorizontalAlignment="Right"/>
                    </DockPanel>
                    <ProgressBar x:Name="CountdownBar" Height="10" Minimum="0" Maximum="100" Value="100" Background="#243041" Foreground="$AccentHex" BorderThickness="0"/>
                </StackPanel>
            </Border>

            <Grid Margin="0,0,0,14">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="12"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <Button x:Name="CancelButton" Grid.Column="0" Height="44" FontSize="14" FontWeight="Bold"
                        Background="#10B981" Foreground="#04130D" BorderThickness="0" Cursor="Hand" IsDefault="True" IsCancel="True"/>
                <Button x:Name="SnoozeButton" Grid.Column="2" Height="44" FontSize="14" FontWeight="Bold"
                        Background="#F59E0B" Foreground="#1F1300" BorderThickness="0" Cursor="Hand"/>
            </Grid>

            <TextBlock x:Name="FooterBlock" FontSize="12" Foreground="#94A3B8" TextWrapping="Wrap" HorizontalAlignment="Center"/>
        </StackPanel>
    </Border>
</Window>
"@

$Reader = New-Object System.Xml.XmlNodeReader $Xaml
$Window = [Windows.Markup.XamlReader]::Load($Reader)

$BadgeBlock = $Window.FindName("BadgeBlock")
$TitleBlock = $Window.FindName("TitleBlock")
$SubtitleBlock = $Window.FindName("SubtitleBlock")
$CountdownCaption = $Window.FindName("CountdownCaption")
$TimerText = $Window.FindName("TimerText")
$CountdownBar = $Window.FindName("CountdownBar")
$CancelButton = $Window.FindName("CancelButton")
$SnoozeButton = $Window.FindName("SnoozeButton")
$FooterBlock = $Window.FindName("FooterBlock")

$Window.Title = $Title
$BadgeBlock.Text = $BadgeText
$TitleBlock.Text = $Title
$SubtitleBlock.Text = $Subtitle
$CountdownCaption.Text = $CountdownLabel
$CancelButton.Content = $CancelText
$SnoozeButton.Content = $SnoozeText
$FooterBlock.Text = $FooterText

$Script:ExitCode = 0
$StartUtc = [DateTime]::UtcNow
$DeadlineUtc = $StartUtc.AddSeconds($Seconds)

function Update-Countdown {
    $Remaining = ($DeadlineUtc - [DateTime]::UtcNow).TotalSeconds
    if ($Remaining -le 0) {
        $TimerText.Text = "00:00"
        $CountdownBar.Value = 0
        $Script:ExitCode = if ($DryRun) { 20 } else { 10 }
        $Timer.Stop()
        $Window.Close()
        return
    }
    $WholeSecs = [Math]::Ceiling($Remaining)
    $Mins = [Math]::Floor($WholeSecs / 60)
    $Secs = $WholeSecs % 60
    $TimerText.Text = ("{0:00}:{1:00}" -f [int]$Mins, [int]$Secs)
    $CountdownBar.Value = [Math]::Max(0.0, [Math]::Min(100.0, ($Remaining / $Seconds) * 100.0))
}

$CancelButton.Add_Click({
    $Script:ExitCode = 0
    $Timer.Stop()
    $Window.Close()
})

$SnoozeButton.Add_Click({
    $Script:ExitCode = 2
    $Timer.Stop()
    $Window.Close()
})

$Timer = New-Object System.Windows.Threading.DispatcherTimer
$Timer.Interval = [TimeSpan]::FromMilliseconds(250)
$Timer.Add_Tick({ Update-Countdown })

Update-Countdown
$Timer.Start()

$Window.Add_Loaded({
    $Window.Activate() | Out-Null
})

[void]$Window.ShowDialog()
$Timer.Stop()
exit $Script:ExitCode
