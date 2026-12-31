$logPath = "C:\Keycloak\keycloak-26.6.3\bin\KeycloakService.out.log"

1..3 | ForEach-Object {
    Add-Content -Path $logPath -Value '2026-06-26 18:00:00,000 type="LOGIN_ERROR" ipAddress="192.168.128.2" user="test_user"'
    Write-Host "Injection de log pour 192.168.128.2 : tentative $_"
    Start-Sleep -Seconds 1
}
