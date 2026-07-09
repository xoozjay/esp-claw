# COM14 触摸监听 60秒 - 记录所有串口数据到日志
$log = "d:\espclaw\esp-claw\application\edge_agent\touch_log.txt"
"=== 触摸监听开始 $(Get-Date -Format 'HH:mm:ss') ===" | Out-File $log -Encoding utf8

$p = New-Object System.IO.Ports.SerialPort
$p.PortName="COM14"; $p.BaudRate=9600; $p.DataBits=8; $p.Parity="None"; $p.StopBits="One"
$p.ReadTimeout=200; $p.WriteTimeout=500

try {
    $p.Open()
    "已连接 COM14 @ 9600" | Out-File $log -Append -Encoding utf8

    # 清缓冲
    while($p.BytesToRead -gt 0){ $b=New-Object byte[] $p.BytesToRead; $p.Read($b,0,$b.Length); Start-Sleep -Milliseconds 20 }

    # 开启触摸上报 sendxy=1
    $c=[System.Text.Encoding]::ASCII.GetBytes("sendxy=1"); $t=[byte[]](0xFF,0xFF,0xFF)
    $p.Write($c,0,$c.Length); $p.Write($t,0,3)
    Start-Sleep -Milliseconds 300
    "sendxy=1 已发送" | Out-File $log -Append -Encoding utf8

    $deadline = (Get-Date).AddSeconds(60)
    $count = 0
    while((Get-Date) -lt $deadline){
        if($p.BytesToRead -gt 0){
            $b=New-Object byte[] $p.BytesToRead; $p.Read($b,0,$b.Length)
            $hex=[string]::Join(" ",($b|ForEach-Object{$_.ToString("X2")}))
            $asc=-join ($b|ForEach-Object{ if($_ -ge 0x20 -and $_ -le 0x7E){[char]$_}else{"."} })
            $count++
            $line = "[$(Get-Date -Format 'ss.fff')] #$count len=$($b.Length) HEX=$hex ASC=$asc"
            $line | Out-File $log -Append -Encoding utf8
        }
        Start-Sleep -Milliseconds 50
    }
    "=== 监听结束,共收到 $count 个数据包 ===" | Out-File $log -Append -Encoding utf8
    # 关触摸上报
    $c=[System.Text.Encoding]::ASCII.GetBytes("sendxy=0"); $p.Write($c,0,$c.Length); $p.Write($t,0,3)
} catch {
    "ERR: $($_.Exception.Message)" | Out-File $log -Append -Encoding utf8
} finally {
    if($p.IsOpen){ $p.Close() }
}
