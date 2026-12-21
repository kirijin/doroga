# doroga - Windows bootstrap (irm doroga.cache-node.online | iex)
# Forces TLS 1.2 (older PowerShell 5.1 / .NET stacks cannot negotiate the
# TLS 1.2-only edge), then downloads the installer from the SAME origin
# (the tag-pinned served copy) and runs it in-process (no file, so the
# default ExecutionPolicy never applies).
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$src = Invoke-RestMethod -Uri 'https://doroga.cache-node.online/win'
& ([scriptblock]::Create($src))
