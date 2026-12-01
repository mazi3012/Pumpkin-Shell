# Phase 6.3 test helper: a stand-in proxy on 127.0.0.1:3128.
# Answers every connection with HTTP 200 "ok". Not a real proxy. Stop it with Ctrl+C.

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 3128)
$listener.Start()
Write-Host 'Stub proxy listening on 127.0.0.1:3128'
while ($true) {
    $client = $listener.AcceptTcpClient()
    try {
        $stream = $client.GetStream()
        $reply = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: 2`r`nConnection: close`r`n`r`nok")
        $stream.Write($reply, 0, $reply.Length)
    } finally {
        $client.Close()
    }
}
