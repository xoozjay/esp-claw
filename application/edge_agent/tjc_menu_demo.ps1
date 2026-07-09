# TJC4832T135_011C 串口屏演示脚本
# 把现有的 t0 文本控件当成整屏文字画布,做一个"工具箱菜单 + 自动轮播各工具详情"的演示。
# 端口 COM14 / 9600bps。xstr 在该固件不可用(0x1E 字体资源),故全部文字走 t0.txt。
#
# 用法:
#   .\tjc_menu_demo.ps1 -Count 1        # 跑 1 个循环(前台,约 17s),首帧打印 ACK 验证
#   .\tjc_menu_demo.ps1 -Count 0        # 无限循环(后台持续播放)
#   .\tjc_menu_demo.ps1 -Restore        # 恢复:显示 t0 + 重绘当前页

param(
    [string]$Port = "COM14",
    [int]$Baud = 9600,
    [int]$Count = 1,          # 循环次数,0=无限
    [switch]$Restore,
    [switch]$Verbose         # 打印每条指令的 ACK
)

# ---------- RGB565 颜色 ----------
$C = @{
    Black  = 0
    White  = 65535
    Green  = 2016
    Cyan   = 2047
    Yellow = 65504
    Orange = 64800
    Red    = 63488
    Magenta= 63519
    Blue   = 31
}

# ---------- 菜单项与详情(每项: 标题, 颜色, 内容) ----------
$Views = @(
    @{ Title="WiFi 测量"; Color=$C.Green;
       Body=@"
=== WiFi 测量 ===

SSID :  DianGroup
信号 :  -48 dBm
信道 :  1
评分 :  86 / 100

状态: 信号强 延迟低
"@ },
    @{ Title="系统信息"; Color=$C.Cyan;
       Body=@"
=== 系统信息 ===

芯片 :  ESP32-S3
主频 :  240 MHz
内存 :  280 KB 空闲
运行 :  01:23:45
温度 :  52.3 C
"@ },
    @{ Title="网络测速"; Color=$C.Yellow;
       Body=@"
=== 网络测速 ===

上行 :  2.3 Mbps
下行 :  18.6 Mbps
延迟 :  24 ms
抖动 :  3 ms

状态: 良好
"@ },
    @{ Title="设备扫描"; Color=$C.Orange;
       Body=@"
=== 设备扫描 ===

在线设备: 4 台

A4:CF:12:..  ESP
B8:27:EB:..  RPi
C0:3F:0E:..  手机
DC:A6:32:..  笔电
"@ },
    @{ Title="GPIO 状态"; Color=$C.Magenta;
       Body=@"
=== GPIO 状态 ===

IO4  : 高  (LED)
IO5  : 低  (继电器)
IO18 : 高  (PWM)
IO19 : 低  (KEY)

电平: 3.3V TTL
"@ },
    @{ Title="关于本机"; Color=$C.White;
       Body=@"
=== 关于本机 ===

设备 :  ESP-CLAW Edge
版本 :  v1.0.0
屏幕 :  TJC4832 480x320
日期 :  2026-07-08

(C) esp-claw
"@ }
)

# ---------- 串口 ----------
$ser = New-Object System.IO.Ports.SerialPort
$ser.PortName=$Port; $ser.BaudRate=$Baud; $ser.DataBits=8
$ser.Parity="None"; $ser.StopBits="One"
$ser.ReadTimeout=600; $ser.WriteTimeout=600
$term = [byte[]](0xFF,0xFF,0xFF)

function Drain(){ while($ser.BytesToRead -gt 0){ $b=New-Object byte[] $ser.BytesToRead; $ser.Read($b,0,$b.Length); Start-Sleep -Milliseconds 20 } }

function Send-Cmd($ascii){
    [void](Drain)
    $c=[System.Text.Encoding]::ASCII.GetBytes($ascii)
    $ser.Write($c,0,$c.Length); $ser.Write($term,0,3)
    if($Verbose){
        Start-Sleep -Milliseconds 200
        if($ser.BytesToRead -gt 0){
            $b=New-Object byte[] $ser.BytesToRead; $ser.Read($b,0,$b.Length)
            Write-Host ("  ACK[{0}] <- {1}" -f ([string]::Join(" ",($b|ForEach-Object{$_.ToString("X2")}))),$ascii)
        }
    }
}

function Set-Txt($asciiPrefix,$text){
    [void](Drain)
    # 字符串赋值必须加双引号,否则值里的 - 等符号会被当表达式解析(报 1A)
    $c=[System.Text.Encoding]::ASCII.GetBytes($asciiPrefix + '"')
    $u=[System.Text.Encoding]::UTF8.GetBytes($text)
    $q=[System.Text.Encoding]::ASCII.GetBytes('"')
    $ser.Write($c,0,$c.Length); $ser.Write($u,0,$u.Length); $ser.Write($q,0,1); $ser.Write($term,0,3)
    if($Verbose){
        Start-Sleep -Milliseconds 200
        if($ser.BytesToRead -gt 0){
            $b=New-Object byte[] $ser.BytesToRead; $ser.Read($b,0,$b.Length)
            Write-Host ("  ACK[{0}] <- t0.txt=..." -f ([string]::Join(" ",($b|ForEach-Object{$_.ToString("X2")}))))
        }
    }
}

function Show-Menu($sel){
    $lines = @()
    $lines += "=== ESP-CLAW 工具箱 ==="
    $lines += "------------------------"
    for($i=0;$i -lt $Views.Count;$i++){
        $cur = if($i -eq $sel){"> "}else{"  "}
        $lines += ($cur + $Views[$i].Title)
    }
    $lines += "------------------------"
    $lines += "自动演示中..."
    Set-Txt "t0.txt=" ($lines -join "`r`n")
}

try{
    $ser.Open()
    Write-Host "已连接 $Port @ $Baud bps"

    if($Restore){
        Send-Cmd "bkcmd=0"
        Send-Cmd "vis t0,1"
        Send-Cmd "page 2"      # 重绘当前页,恢复原 WiFi 界面
        Write-Host "已恢复: t0 显示 + page2 重绘"
        return
    }

    # ---- 初始化画面 ----
    Send-Cmd "bkcmd=3"                 # 首帧要 ACK 验证
    Send-Cmd "fill 0,0,480,320,0"      # 清黑底
    Send-Cmd "vis t0,1"                # 显示 t0
    Send-Cmd "t0.bco=0"                # t0 背景黑,与屏幕融合
    Send-Cmd "t0.pco=$($C.White)"      # 白字
    Send-Cmd "t0.xcen=0"               # 左对齐(若可写)
    Set-Txt "t0.txt=" "ESP-CLAW 工具箱`r`n正在加载..."
    Start-Sleep -Milliseconds 600

    # 进入循环后关掉 ACK,避免缓冲堆积,画面更顺
    Send-Cmd "bkcmd=0"

    $cycle = 0
    while($Count -eq 0 -or $cycle -lt $Count){
        $cycle++
        Write-Host "[$cycle] 菜单轮播..."
        # 菜单高亮逐项下移
        for($s=0;$s -lt $Views.Count;$s++){
            Send-Cmd "t0.pco=$($C.White)"
            Show-Menu $s
            Start-Sleep -Milliseconds 700
        }
        # 逐个工具详情
        foreach($v in $Views){
            Send-Cmd "t0.pco=$($v.Color)"
            Set-Txt "t0.txt=" $v.Body
            Start-Sleep -Milliseconds 1900
        }
    }

    # 有限次跑完,收尾回到菜单
    Send-Cmd "t0.pco=$($C.White)"
    Show-Menu 0
    Write-Host "演示结束(共 $cycle 循环)。恢复原界面: -Restore"
}
catch{
    Write-Host "ERR: $($_.Exception.Message)"
}
finally{
    if($ser.IsOpen){ $ser.Close() }
}
