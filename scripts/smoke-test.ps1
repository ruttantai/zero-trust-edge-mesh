#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Smoke test script for Zero Trust Edge Mesh control plane
.DESCRIPTION
    Tests the authorization policies and API endpoints
#>

param(
    [string]$BaseUrl = "http://localhost:8081",
    [int]$Timeout = 5
)

$ErrorActionPreference = "Stop"

function Test-Endpoint {
    param(
        [string]$Name,
        [string]$Method,
        [string]$Path,
        [hashtable]$Body,
        [int]$ExpectedStatus = 200
    )

    try {
        $url = "$BaseUrl$Path"
        $params = @{
            Uri             = $url
            Method          = $Method
            TimeoutSec      = $Timeout
            UseBasicParsing = $true
        }

        if ($Body) {
            $params.ContentType = "application/json"
            $params.Body = ($Body | ConvertTo-Json)
        }

        $response = Invoke-WebRequest @params -ErrorAction Continue

        if ($response.StatusCode -eq $ExpectedStatus) {
            Write-Host "✓ $Name" -ForegroundColor Green
            return @{
                Success = $true
                Status  = $response.StatusCode
                Body    = $response.Content
            }
        }
        else {
            Write-Host "✗ $Name (Expected $ExpectedStatus, got $($response.StatusCode))" -ForegroundColor Red
            return @{
                Success = $false
                Status  = $response.StatusCode
                Body    = $response.Content
            }
        }
    }
    catch {
        $statusCode = $_.Exception.Response.StatusCode.Value__
        if ($statusCode -eq $ExpectedStatus) {
            Write-Host "✓ $Name" -ForegroundColor Green
            return @{
                Success = $true
                Status  = $statusCode
                Body    = $_.Exception.Response.Content
            }
        }
        else {
            Write-Host "✗ $Name (Error: $($_.Exception.Message))" -ForegroundColor Red
            return @{
                Success = $false
                Error   = $_.Exception.Message
            }
        }
    }
}

Write-Host "Zero Trust Edge Mesh - Smoke Test Suite" -ForegroundColor Cyan
Write-Host "Testing against: $BaseUrl" -ForegroundColor Cyan
Write-Host ""

# Test 1: Health check
Write-Host "Testing basic connectivity..." -ForegroundColor Yellow
Test-Endpoint -Name "Health endpoint" -Method GET -Path "/health" -ExpectedStatus 200 | Out-Null

# Test 2: Status endpoint
Test-Endpoint -Name "Status endpoint" -Method GET -Path "/status" -ExpectedStatus 200 | Out-Null

# Test 3: Metrics endpoint
Test-Endpoint -Name "Metrics endpoint" -Method GET -Path "/metrics" -ExpectedStatus 200 | Out-Null

Write-Host ""
Write-Host "Testing authorization policies..." -ForegroundColor Yellow

# Test 4: API Gateway access (should be allowed)
$result = Test-Endpoint -Name "API Gateway full access" `
    -Method POST `
    -Path "/authorize" `
    -Body @{
    source    = "api-gateway"
    target    = "backend"
    action    = "read"
    path      = "/data"
    method    = "GET"
    timestamp = (Get-Date -AsUTC -Format "o")
} `
    -ExpectedStatus 200

if ($result.Success) {
    $response = $result.Body | ConvertFrom-Json
    if ($response.allow) {
        Write-Host "  ✓ API Gateway correctly allowed" -ForegroundColor Green
    }
    else {
        Write-Host "  ✗ API Gateway should be allowed but was denied" -ForegroundColor Red
    }
}

# Test 5: Incident Service read access (should be allowed)
$result = Test-Endpoint -Name "Incident Service read access" `
    -Method POST `
    -Path "/authorize" `
    -Body @{
    source    = "incident-service"
    target    = "backend"
    action    = "read"
    path      = "/incidents"
    method    = "GET"
    timestamp = (Get-Date -AsUTC -Format "o")
} `
    -ExpectedStatus 200

if ($result.Success) {
    $response = $result.Body | ConvertFrom-Json
    if ($response.allow) {
        Write-Host "  ✓ Incident Service read correctly allowed" -ForegroundColor Green
    }
    else {
        Write-Host "  ✗ Incident Service read should be allowed but was denied" -ForegroundColor Red
    }
}

# Test 6: Incident Service write access (should fail for unauthorized path)
$result = Test-Endpoint -Name "Incident Service unauthorized write" `
    -Method POST `
    -Path "/authorize" `
    -Body @{
    source    = "incident-service"
    target    = "backend"
    action    = "write"
    path      = "/admin"
    method    = "POST"
    timestamp = (Get-Date -AsUTC -Format "o")
} `
    -ExpectedStatus 403

if ($result.Success) {
    $response = $result.Body | ConvertFrom-Json
    if (-not $response.allow) {
        Write-Host "  ✓ Unauthorized write correctly denied" -ForegroundColor Green
    }
    else {
        Write-Host "  ✗ Unauthorized write should be denied but was allowed" -ForegroundColor Red
    }
}

# Test 7: Billing Service read access
$result = Test-Endpoint -Name "Billing Service read access" `
    -Method POST `
    -Path "/authorize" `
    -Body @{
    source    = "billing-service"
    target    = "backend"
    action    = "read"
    path      = "/billing"
    method    = "GET"
    timestamp = (Get-Date -AsUTC -Format "o")
} `
    -ExpectedStatus 200

if ($result.Success) {
    $response = $result.Body | ConvertFrom-Json
    if ($response.allow) {
        Write-Host "  ✓ Billing Service read correctly allowed" -ForegroundColor Green
    }
    else {
        Write-Host "  ✗ Billing Service read should be allowed but was denied" -ForegroundColor Red
    }
}

# Test 8: Unknown service (should be denied)
$result = Test-Endpoint -Name "Unknown service access" `
    -Method POST `
    -Path "/authorize" `
    -Body @{
    source    = "unknown-service"
    target    = "backend"
    action    = "read"
    path      = "/data"
    method    = "GET"
    timestamp = (Get-Date -AsUTC -Format "o")
} `
    -ExpectedStatus 403

if ($result.Success) {
    $response = $result.Body | ConvertFrom-Json
    if (-not $response.allow) {
        Write-Host "  ✓ Unknown service correctly denied" -ForegroundColor Green
    }
    else {
        Write-Host "  ✗ Unknown service should be denied but was allowed" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "Smoke test completed!" -ForegroundColor Cyan
