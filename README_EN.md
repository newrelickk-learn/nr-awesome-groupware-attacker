# nr-awesome-groupware-attacker

A collection of tools that generate simulated attack traffic against `nr-awesome-groupware`.  
Used as a hands-on exercise environment for learning how New Relic detects and records threat data.

---

## Overview

This repository contains scripted attack scenarios targeting `nr-awesome-groupware`.  
By generating requests that resemble real attack patterns, you can observe how New Relic  
dashboards and alerts respond in practice.

> **Notice**: These tools are for learning and exercise purposes only.  
> Use against systems you do not own or have explicit permission to test is prohibited.

---

## Directory Structure

```
attacks/                ← Attack scripts (bash)
  common.sh             ← Shared variables and helper functions
  run_all.sh            ← Run all scripts at once
  00_recon.sh           ← Reconnaissance
  01_enum_users.sh      ← User enumeration
  02_bruteforce.sh      ← Brute-force login
  03_sqli.sh            ← SQL injection attempts
  04_xss.sh             ← Cross-site scripting attempts
  05_idor.sh            ← IDOR attempts
  06_lfi.sh             ← Local file inclusion attempts
  07_ssrf_cmdi.sh       ← SSRF / command injection attempts
  08_file_upload.sh     ← Malicious file upload attempts
  09_mass_assign.sh     ← Mass assignment attempts
  10_deserialize.sh     ← Deserialization attempts
  11_redirect.sh        ← Open redirect attempts
  12_memory_shape.sh    ← Memory shape attempts

nr/                     ← New Relic Terraform (dashboards and alerts)
  main.tf
  variables.tf
  dashboard_base.tf
  dashboard_lv1.tf
  dashboard_lv2.tf
  alerts.tf

playwright/             ← Playwright attack scenarios
plans/                  ← Design documents
docker/                 ← Docker configuration
```

---

## Usage

### Running Attack Scripts

```bash
# Set the target URL
export TARGET_URL="http://localhost:8080"

# Run an individual script
cd attacks
bash 02_bruteforce.sh

# Run all scripts at once
bash run_all.sh
```

### Running ZAP Scans

```bash
bash zap-scan-loop.sh
```

### Running in a Loop

```bash
bash run-loop.sh
```

---

## New Relic Dashboard and Alert Setup

Use the Terraform configuration under `nr/` to create dashboards and alert policies for observing attacks.  
See [`nr/README.md`](nr/README.md) for details.

```bash
cd nr/
terraform init
terraform apply -var="api_key=NRAK-xxxxxxxxxxxx"
```

---

## Development Guidelines

- Scripts under `attacks/` must use the shared variables and functions in `common.sh`.
- Control the target URL via the `TARGET_URL` environment variable; do not hardcode it.
- When adding a new attack pattern, create a file with the next sequence number (e.g., `13_xxx.sh`).
- Always run `terraform plan` to review the diff before applying Terraform changes.
