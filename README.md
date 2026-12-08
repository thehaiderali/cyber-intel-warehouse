# Cyber Intel Warehouse

DL3004 Phase 2 - PostgreSQL implementation of the Cybersecurity Vulnerability Prioritization and Asset Risk Intelligence Data Warehouse designed in Phase 1.

**Team:** Afras Shahnawaz (24L-2547), Rana Nauman Iqbal (24L-2565), Haider Ali (24L-2522)

## Project Overview

This data warehouse ingests cybersecurity threat intelligence from multiple sources to provide actionable insights for vulnerability prioritization and asset risk management. The system integrates:

- **NVD (National Vulnerability Database)**: CVE records with CVSS scores, descriptions, and CWE classifications
- **EPSS (Exploit Prediction Scoring System)**: Probability of exploitation scores for vulnerabilities
- **CISA KEV (Known Exploited Vulnerabilities)**: Catalog of vulnerabilities actively exploited in the wild
- **Asset Inventory**: Organization's IT assets with installed software, criticality, and exposure information

The warehouse enables security teams to:
- Prioritize remediation based on composite risk scores (CVSS + EPSS + KEV + asset criticality)
- Track vulnerability exposure across the asset portfolio
- Monitor KEV compliance and remediation SLAs
- Analyze trends in vulnerability publications and exploit activity
- Allocate remediation resources by department, owner, and environment

## Architecture

```
Source files (NVD JSON, EPSS CSV, CISA KEV JSON, asset inventory CSV)
        |
project_staging    raw_* (as-is)  ->  stg_* (cleaned, typed, de-duplicated)
        |
project_dw         dimensions, bridges, facts (surrogate keys)
        |
project_reporting  views for the business questions
```

### Schema Layers

**project_staging**: Raw landing tables, cleaned staging tables, ETL audit logs, and data quality check results. Handles data ingestion, cleaning, and validation.

**project_dw**: Star schema with 9 dimensions, 3 bridge tables, and 3 fact tables. Uses surrogate keys with SCD Type 2 for slowly changing dimensions (assets and CVEs).

**project_reporting**: Business intelligence views answering 12 key business questions plus KPI summaries and OLAP analysis views.

## Database scripts

| Script | Purpose |
|---|---|
| `sql/00_create_database.sql` | Creates the `intel_dw` database |
| `sql/01_create_schemas.sql` | Creates `project_staging`, `project_dw`, `project_reporting` |
| `sql/02_staging_ddl.sql` | ETL audit log, raw landing tables, reference tables, cleaned staging tables |
| `sql/03_dw_ddl.sql` | 9 dimensions, 3 bridge tables, 3 fact tables |
| `sql/tests/test_01_ddl.sql` | Automated structure and constraint tests |

Run order (PostgreSQL 15+):

```
psql -U postgres -d postgres -f sql/00_create_database.sql
psql -U postgres -d intel_dw -f sql/01_create_schemas.sql
psql -U postgres -d intel_dw -f sql/02_staging_ddl.sql
psql -U postgres -d intel_dw -f sql/03_dw_ddl.sql
```

## Data Sources

| Source | Format | Description | Update Frequency |
|---|---|---|---|
| NVD CVE Database | JSON | Complete CVE records with CVSS scores, descriptions, CWE mappings, affected products | Daily |
| EPSS Scores | CSV | Exploit prediction probability and percentile scores for each CVE | Daily |
| CISA KEV Catalog | JSON | Known exploited vulnerabilities with due dates and ransomware associations | Weekly |
| Asset Inventory | CSV | IT assets with installed software, criticality, exposure, ownership | As needed |

### Data Source Options

**Option A (Public Data)**: Uses real NVD, EPSS, and CISA KEV data from public APIs with synthetic asset inventory.

**Option B (Synthetic)**: Generates 130 synthetic assets with injected dirty data (duplicates, NULLs, inconsistent formatting) to demonstrate data cleaning capabilities.

Both options produce the required 10,000+ fact rows and 100+ dimension records.

## Tests

`sql/tests/test_01_ddl.sql` checks the structure against the Phase 1 ERD (every table and column, primary and foreign keys) and checks that the constraints accept valid rows and reject invalid ones (business rules BR-01 to BR-07, fact grain, SCD Type 2, surrogate keys). It runs in a rolled-back transaction, restores identity sequences, and exits non-zero if any test fails.

```
psql -U postgres -d intel_dw -v ON_ERROR_STOP=1 -f sql/tests/test_01_ddl.sql
```

## Business Questions & Reporting Views

The warehouse answers 12 key business questions through views in `project_reporting`:

| View | Business Question | Key Metrics |
|---|---|---|
| `vw_q01_cve_risk_ranking` | Which CVEs have the highest overall risk-priority score? | Risk priority score, CVSS, EPSS, KEV status |
| `vw_q02_critical_high_cves` | Which vulnerabilities have Critical or High CVSS severity? | CVSS base score, severity category |
| `vw_q03_top_epss` | Which CVEs have the highest EPSS exploitation probability? | EPSS score, EPSS percentile |
| `vw_q04_kev_cves` | Which vulnerabilities are listed in the CISA KEV catalog? | KEV listed flag, ransomware use |
| `vw_q05_kev_remediation_due` | Which KEV vulnerabilities have remediation dates overdue or approaching? | Days to due date, KEV status |
| `vw_q06_severity_distribution` | How many vulnerabilities fall into each CVSS severity category? | Count by severity (Critical, High, Medium, Low) |
| `vw_q07_vendor_product_cves` | Which vendors and products have the most vulnerabilities? | CVE count by vendor/product |
| `vw_q08_cwe_high_risk` | Which CWE categories occur most in high-risk vulnerabilities? | CWE frequency, top weaknesses |
| `vw_q09_publication_kev_trend` | How do CVE publications and KEV additions change over time? | Monthly/quarterly/yearly trends |
| `vw_q10_ransomware_kev` | Which KEV vulnerabilities are associated with ransomware campaigns? | Ransomware use flag, KEV details |
| `vw_q11_asset_exposure` | Which critical and internet-facing assets have greatest exposure? | Exposure count, asset criticality |
| `vw_q12_remediation_workload` | Which departments, owners, or environments have largest workload? | Vulnerability count by department/owner/environment |

### Additional Reporting Views

- `vw_kpi_summary`: Headline KPIs (total CVEs, KEV count, high-risk assets, overdue remediations)
- `vw_daily_risk_trend`: Daily risk metrics across all snapshots
- `vw_monthly_risk_trend`: Monthly CVE publications with growth rates (OLAP)
- `vw_department_analysis`: Department workload and priority ranking (OLAP)
- `vw_vendor_product_risk`: Vendor/product vulnerability analysis (OLAP)

## Power BI Dashboards

Interactive Power BI dashboards are available in `reports/pbix dashboards/` (screenshots included). The dashboards visualize:

### 1. Executive Overview Dashboard

![Executive Overview Dashboard](reports/pbix%20dashboards/Screenshot%202026-12-08%20095224.png)

- High-level KPIs: Total CVEs, KEV count, Critical vulnerabilities
- Risk band distribution (Critical, High, Medium, Low)
- Asset exposure summary by criticality
- Remediation status overview

### 2. Vulnerability Intelligence Dashboard

![Vulnerability Intelligence Dashboard](reports/pbix%20dashboards/Screenshot%202026-12-08%20095232.png)

- Top CVEs by risk priority score
- CVSS severity distribution
- EPSS exploitation probability trends
- KEV catalog compliance status
- Ransomware-associated vulnerabilities

### 3. Asset Exposure Dashboard

![Asset Exposure Dashboard](reports/pbix%20dashboards/Screenshot%202026-12-08%20095242.png)

- Critical and internet-facing assets with highest exposure
- Vulnerability count by asset
- Asset criticality vs. exposure matrix
- Department and owner workload distribution

### 4. Trend Analysis Dashboard

![Trend Analysis Dashboard](reports/pbix%20dashboards/Screenshot%202026-12-08%20095250.png)

- CVE publication trends over time (monthly/quarterly/yearly)
- KEV additions and removals timeline
- Risk score evolution
- Remediation velocity metrics

The dashboards connect directly to the PostgreSQL database and refresh automatically as new data is loaded through the ETL pipeline.

## Testing Suite

Comprehensive automated test suite with 10 test files covering all aspects of the data warehouse:

| Test File | Purpose | Coverage |
|---|---|---|
| `test_01_ddl.sql` | Database structure validation against Phase 1 ERD | Tables, columns, PK/FK constraints, business rules BR-01 to BR-07 |
| `test_02_etl.sql` | ETL pipeline end-to-end validation | Data flow from raw to facts, row counts, transformations |
| `test_03_database_connection.sql` | Database connectivity and schema access | Connection strings, schema permissions |
| `test_04_schema_validation.sql` | Schema compliance checks | Data types, constraints, naming conventions |
| `test_05_reference_data.sql` | Reference data integrity | Controlled values, mappings, risk bands |
| `test_06_data_quality.sql` | Data quality rule validation | Completeness, accuracy, integrity, uniqueness |
| `test_07_function_logic.sql` | Custom function testing | Version matching, risk scoring, date key generation |
| `test_08_reporting_views.sql` | Reporting view validation | View existence, accessibility, column counts, data returns |
| `test_09_etl_pipeline.sql` | ETL pipeline step validation | Each ETL step, transaction handling, error recovery |
| `test_10_integration.sql` | Cross-system integration tests | End-to-end workflows, edge cases |

### Running Tests

```bash
# Run all tests
psql -U postgres -d intel_dw -v ON_ERROR_STOP=1 -f sql/tests/test_01_ddl.sql
psql -U postgres -d intel_dw -v ON_ERROR_STOP=1 -f sql/tests/test_02_etl.sql
psql -U postgres -d intel_dw -v ON_ERROR_STOP=1 -f sql/tests/test_08_reporting_views.sql
# ... (run all 10 test files)
```

All tests run in rolled-back transactions to avoid affecting production data. Tests exit with non-zero status on failure.

## Performance Optimization

### Indexing Strategy

Optimized indexes are available in `sql/aggregation/create_optimization_indexes.sql` to improve query performance:

- **Foreign key indexes** on all fact table foreign keys for fast dimension joins
- **Composite indexes** on frequently queried column combinations (e.g., assessment_date + cve_key)
- **Covering indexes** for reporting views to eliminate table lookups
- **Partial indexes** on active records (WHERE is_current = TRUE) for SCD Type 2 dimensions

### Analytical Queries

The `sql/aggregation/` folder contains:

- `analytical_queries.sql`: Complex analytical queries for deep-dive analysis
- `olap_queries.sql`: OLAP-style queries with window functions and aggregations
- `olap_views.sql`: Pre-built OLAP views for time-series and trend analysis
- `run_explain_analyze.sql`: Query execution plan analysis for performance tuning

See `reports/Indexing_Report.pdf` for detailed performance benchmarks and index usage statistics.

## Risk Scoring Methodology

### Vulnerability Risk Score (CVE Level)

Used in `fact_vulnerability_intelligence_snapshot`:

```
Vulnerability Risk Score = (CVSS/10 × 35) + (EPSS × 30) + (KEV × 20)
Rescaled from 0-85 to 0-100 range
```

**Components:**
- CVSS Base Score (35% weight): Severity and impact
- EPSS Score (30% weight): Probability of exploitation
- KEV Listed (20% weight): Known exploited vulnerability
- Ransomware Use (15% weight): Associated with ransomware campaigns

### Risk Priority Score (Asset-CVE Level)

Used in `fact_asset_vulnerability_exposure`:

```
Risk Priority Score = (CVSS/10 × 35) + (EPSS × 30) + (KEV × 20) + (Criticality/4 × 10) + (Internet Exposed × 5)
Range: 0-100
```

**Additional Components:**
- Asset Criticality (10% weight): 1-4 scale based on business importance
- Internet Exposure (5% weight): Reachable from internet

### Risk Bands

| Band | Score Range | Priority Rank | Remediation SLA |
|---|---|---|---|
| Critical | 70-100 | 1 (act first) | 15 days |
| High | 50-69.99 | 2 | 30 days |
| Medium | 30-49.99 | 3 | 60 days |
| Low | 0-29.99 | 4 | 90 days |

KEV-listed vulnerabilities override SLA and require immediate remediation per CISA directives.

## Prerequisites & Setup

### System Requirements

- **PostgreSQL**: Version 15 or higher
- **Memory**: Minimum 4GB RAM (8GB recommended for full data loads)
- **Disk Space**: 2GB+ for database and logs
- **Operating System**: Windows, Linux, or macOS with PostgreSQL client tools

### Initial Setup

```bash
# 1. Create the database
psql -U postgres -d postgres -f sql/00_create_database.sql

# 2. Create schemas
psql -U postgres -d intel_dw -f sql/01_create_schemas.sql

# 3. Create staging layer tables
psql -U postgres -d intel_dw -f sql/02_staging_ddl.sql

# 4. Create data warehouse schema
psql -U postgres -d intel_dw -f sql/03_dw_ddl.sql

# 5. Load functions and views
psql -U postgres -d intel_dw -f sql/04_functions.sql
psql -U postgres -d intel_dw -f sql/05_reporting_views.sql
```

### Loading Data

```bash
# Quick start with sample data (2 batches, ~2 minutes)
psql -U postgres -d intel_dw -v data_dir=<path/to/data> -f sql/run/setup_database.sql
psql -U postgres -d intel_dw -v data_dir=<path/to/data> -f sql/run/load_sample_batches.sql

# Full historical load (39 batches)
psql -U postgres -d intel_dw -v data_dir=<path/to/data> -f sql/run/load_all_batches.sql
```

### Running Individual Batches

```bash
# Load a single batch (replace <batch_id> and <data_dir>)
psql -U postgres -d intel_dw -v batch_id=<batch_id> -v data_dir=<path/to/data> -f sql/run/load_batch.sql
```

Each batch runs in a single transaction and is skipped if already loaded (tracked in `etl_batch_log`).

## Reports & Documentation

### Available Reports

All reports are generated from SQL scripts in `sql/reports/` and saved in `reports/`:

| Report | Format | Description |
|---|---|---|
| Data Cleaning Report | PDF, HTML | ETL cleaning statistics, rejected rows, data quality issues |
| Data Quality Report | PDF, HTML | Completeness, accuracy, integrity, uniqueness, validity checks |
| Indexing Report | PDF, HTML | Index usage statistics, query performance benchmarks |
| Business Report | PDF | Executive summary, findings, recommendations |

### Documentation

- **Data Dictionary** (`docs/data_dictionary.md`): Complete schema documentation for all dimensions, bridges, and fact tables
- **Phase 2 Checklist** (`docs/phase2_checklist.md`): Mapping of requirements to implementation files
- **README.md** (this file): Project overview, setup instructions, and usage guide

### Generating Reports

```bash
# Data Cleaning Report
psql -U postgres -d intel_dw -f sql/reports/data_cleaning_report.sql > reports/Data_Cleaning_Report.html

# Data Quality Report
psql -U postgres -d intel_dw -f sql/reports/data_quality_report.sql > reports/Data_Quality_Report.html
```

## Data Quality & ETL Audit

### Data Quality Checks

Two levels of data quality validation:

**Batch-Level Checks** (`sql/dq/70_dq_batch_checks.sql`):
- Row reconciliation (source vs. loaded counts)
- EPSS/CVSS/KEV data consistency
- Formula validation (risk scores, SLA calculations)
- Run after each batch load

**Warehouse-Level Checks** (`sql/dq/71_dq_warehouse_checks.sql`):
- Referential integrity (orphan foreign keys = 0)
- Uniqueness constraints
- Validity checks (controlled values, date ranges)
- Completeness checks (required fields non-NULL)
- Run on entire warehouse

Results stored in `project_staging.dq_check_result` with pass/fail status and details.

### ETL Audit Trail

Comprehensive audit logging in `project_staging`:

- `etl_batch_log`: Batch metadata, timestamps, row counts, status
- `etl_step_log`: Step-by-step ETL execution with timing
- `etl_cleaning_stat`: Cleaning statistics per table and batch
- `stg_reject`: Rejected rows with rejection reason

Query audit tables to track data lineage and troubleshoot issues:

```sql
-- View batch load history
SELECT * FROM project_staging.etl_batch_log ORDER BY batch_id;

-- View cleaning statistics
SELECT * FROM project_staging.etl_cleaning_stat ORDER BY batch_id, table_name;

-- View rejected rows
SELECT * FROM project_staging.stg_reject ORDER BY batch_id, table_name;
```

## Slowly Changing Dimensions (SCD Type 2)

Two dimensions use SCD Type 2 to track historical changes:

### dim_asset (SCD Type 2)

Tracks changes to asset attributes over time:
- Owner, department, location changes
- Criticality level updates
- Exposure level modifications
- Asset status transitions (Active → Maintenance → Decommissioned)

**SCD Columns:**
- `row_hash`: MD5 hash of tracked attributes for change detection
- `effective_start_date`: When this version became active
- `effective_end_date`: When this version was superseded (9999-12-31 for current)
- `is_current`: TRUE for the active version

### dim_cve (SCD Type 2)

Tracks changes to CVE records when NVD updates them:
- CVSS score changes
- Description updates
- CWE classification changes
- Status modifications

**Change Detection:**
- `last_modified_at`: Exact NVD lastModified timestamp
- `row_hash`: MD5 hash of tracked attributes
- New version created when NVD modifies the CVE

Query current vs. historical versions:

```sql
-- Current assets only
SELECT * FROM project_dw.dim_asset WHERE is_current = TRUE;

-- Asset history
SELECT * FROM project_dw.dim_asset WHERE asset_id = 'AST-APACHE-01' ORDER BY effective_start_date;

-- CVE version history
SELECT * FROM project_dw.dim_cve WHERE cve_id = 'CVE-2021-41773' ORDER BY effective_start_date;
```

## Troubleshooting & FAQ

### Common Issues

**Q: Batch load fails with "duplicate key value violates unique constraint"**
- A: Check if the batch was already loaded: `SELECT * FROM project_staging.etl_batch_log WHERE batch_id = <id>`
- If it exists, the batch is skipped by design. Use a different batch_id or clear the log.

**Q: Data quality checks show FAIL status**
- A: Review `project_staging.dq_check_result` for specific failure details
- Check `project_staging.stg_reject` for rejected rows and reasons
- Verify source data format matches expected schema

**Q: Query performance is slow**
- A: Run `sql/aggregation/create_optimization_indexes.sql` to create indexes
- Use `sql/aggregation/run_explain_analyze.sql` to analyze query plans
- Consider filtering by date ranges to reduce result sets

**Q: Power BI dashboards show no data**
- A: Verify the database is loaded: `SELECT COUNT(*) FROM project_dw.fact_asset_vulnerability_exposure`
- Check connection string in Power BI (server, database, credentials)
- Ensure views exist: `SELECT * FROM information_schema.views WHERE table_schema = 'project_reporting'`

### Getting Help

- Review the data dictionary: `docs/data_dictionary.md`
- Check the Phase 2 checklist: `docs/phase2_checklist.md`
- Run test suite to validate installation: `sql/tests/test_01_ddl.sql` through `test_10_integration.sql`
- Examine ETL audit logs in `project_staging.etl_batch_log` and `etl_step_log`

## Differences from the Phase 1 design

| Change | Reason |
|---|---|
| Fact flags (`version_match_flag`, `internet_exposed_flag`, ...) are `SMALLINT` 0/1 instead of `BOOLEAN` | Consistent with `kev_listed_flag` in the data dictionary; flags can be summed |
| `bridge_cve_product.cpe_version`, `cpe_criteria` added | NVD often pins an exact affected version instead of a range; needed for version matching |
| `fact_asset_vulnerability_exposure.first_detected_date_key` added | Source for `days_open` |
| `dim_risk_band.remediation_sla_days` added | Remediation due date for findings that are not in KEV |
| `dim_cve` / `dim_asset` carry `row_hash` (and `last_modified_at` on `dim_cve`) | Change detection for SCD Type 2 |
| Key `-1` reserved in every dimension | "Unknown" member so fact foreign keys are never NULL |

## ETL pipeline (SQL only, run with psql)

```
sql/04_functions.sql            cleaning, version-range matching, date keys, risk scores
sql/05_reporting_views.sql      project_reporting views for business questions Q1-Q12 + KPIs
sql/etl/10_seed_reference_data  controlled values, software->CPE map, dim_date, risk bands, unknown members
sql/etl/20_extract_batch        raw files -> raw_* (psql \copy, as-is)
sql/etl/21_generate_synthetic   130 synthetic assets with injected dirty data (Option B)
sql/etl/30-33_clean_*           raw_* -> stg_* (dedup, NULLs, standardise text, types, rejects)
sql/etl/40-43_load_dim_*        dimensions with surrogate keys (SCD2 for dim_asset, dim_cve)
sql/etl/50_load_bridges         CVE-product, CVE-CWE, product-software bridges
sql/etl/60-62_load_fact_*       facts via business key -> surrogate key lookups
sql/dq/70_dq_batch_checks       per batch: row reconciliation, EPSS/CVSS/KEV reconciliation, formula checks
sql/dq/71_dq_warehouse_checks   integrity (orphan FKs = 0), uniqueness, validity, completeness
sql/run/                        setup_database, load_batch, load_sample_batches, load_all_batches
```

```
psql -U postgres -d postgres -f sql/00_create_database.sql
psql -U postgres -d intel_dw -f sql/run/setup_database.sql
psql -U postgres -d intel_dw -v data_dir=<cyber-threat-intel/data/sample_raw> -f sql/run/load_sample_batches.sql   # ~2 min
psql -U postgres -d intel_dw -v data_dir=<cyber-threat-intel/data/sample_raw> -f sql/run/load_all_batches.sql      # full history
psql -U postgres -d intel_dw -v ON_ERROR_STOP=1 -f sql/tests/test_02_etl.sql
```

Each batch runs in one transaction and is skipped if already loaded (`etl_batch_log` watermark).
Cleaning results: `project_staging.etl_cleaning_stat`, `stg_reject`, `etl_step_log`. Data quality results: `project_staging.dq_check_result`.

Risk bands (Phase 1 did not define thresholds): Critical >= 70, High 50-69.99, Medium 30-49.99, Low < 30; fix targets 15/30/60/90 days.

Full load result (all 39 batches, `sql/run/load_all_batches.sql`): 141 assets (from 243 raw rows: 93 duplicates, 5 BR-06, 4 missing IDs), 72,009 `dim_cve` rows (all versions), 46,880 fact rows (33,791 exposure, 7,590 vulnerability snapshot, 5,499 inventory), 0 FAIL in the data quality checks. The 10,000+ fact-row target is met. A smaller sample load (full load + 2 batches) is available with `load_sample_batches.sql`.

## Repository

**GitHub Repository**: https://github.com/thehaiderali/cyber-intel-warehouse

The repository contains all SQL scripts, documentation, reports, and Power BI dashboard screenshots for the Cyber Intel Warehouse project.
