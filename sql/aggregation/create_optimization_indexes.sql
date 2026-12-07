/*
   create_optimization_indexes.sql
   Performance indexes for query optimization.
   Schema: project_dw (indexes on fact and dimension tables).

   These indexes improve performance for:
   - Date-based queries (assessment_date, remediation_due_date)
   - Risk band filtering (high-risk exposures)
   - KEV status queries
   - Remediation status filtering
   - Composite indexes for common join patterns

   Run: psql -U postgres -d intel_dw -f sql/aggregation/create_optimization_indexes.sql
*/

SET client_min_messages = warning;
SET search_path = project_dw;

-- Composite index for date + risk band queries
-- Improves: Monthly risk trend, time-series analysis
CREATE INDEX IF NOT EXISTS ix_fvis_date_risk 
    ON fact_vulnerability_intelligence_snapshot (assessment_date_key, risk_band_key);

-- Composite index for date + asset queries
-- Improves: Asset exposure analysis, workload by owner
CREATE INDEX IF NOT EXISTS ix_fave_date_asset 
    ON fact_asset_vulnerability_exposure (assessment_date_key, asset_key);

-- Partial index for KEV-listed CVEs
-- Improves: KEV-specific queries, ransomware analysis
CREATE INDEX IF NOT EXISTS ix_fvis_kev_flag 
    ON fact_vulnerability_intelligence_snapshot (kev_listed_flag) 
    WHERE kev_listed_flag = 1;

-- Partial index for high-risk exposures
-- Improves: Critical/High severity filtering
-- Note: Cannot use subquery in index predicate, so we check against known risk band keys
CREATE INDEX IF NOT EXISTS ix_fave_high_risk 
    ON fact_asset_vulnerability_exposure (risk_band_key, assessment_date_key)
    WHERE risk_band_key IN (1, 2);  -- Assuming Critical=1, High=2 based on priority_rank

-- Index for remediation status and due date
-- Improves: Overdue queries, workload analysis
CREATE INDEX IF NOT EXISTS ix_fave_remediation_status 
    ON fact_asset_vulnerability_exposure (remediation_status, remediation_due_date_key);

-- Index for CVSS severity filtering
-- Improves: Severity distribution queries
CREATE INDEX IF NOT EXISTS ix_cvss_severity 
    ON dim_cvss (base_severity);

-- Composite index for asset environment and criticality
-- Improves: Environment-based analysis, criticality distribution
CREATE INDEX IF NOT EXISTS ix_asset_env_criticality 
    ON dim_asset (environment, criticality_level);

-- Index for department-based queries
-- Improves: Department workload analysis
CREATE INDEX IF NOT EXISTS ix_asset_department 
    ON dim_asset (department_name);

-- Partial index for internet-exposed assets
-- Improves: Internet exposure analysis
CREATE INDEX IF NOT EXISTS ix_asset_internet_exposed 
    ON dim_asset (asset_key, internet_exposed_flag)
    WHERE internet_exposed_flag = true;

-- Composite index for product-based queries
-- Improves: Vendor/product risk analysis
CREATE INDEX IF NOT EXISTS ix_bridge_product 
    ON bridge_cve_product (product_key);

-- Index for CVE-based product lookups
-- Improves: CVE → product mapping queries
CREATE INDEX IF NOT EXISTS ix_bridge_cve 
    ON bridge_cve_product (cve_key);

-- Index for CWE-based analysis
-- Improves: CWE frequency queries
CREATE INDEX IF NOT EXISTS ix_bridge_cwe 
    ON bridge_cve_cwe (cwe_key);

-- Index for date-based trend queries
-- Improves: Time-series analysis on facts
CREATE INDEX IF NOT EXISTS ix_fvis_assessment_date 
    ON fact_vulnerability_intelligence_snapshot (assessment_date_key);

CREATE INDEX IF NOT EXISTS ix_fave_assessment_date 
    ON fact_asset_vulnerability_exposure (assessment_date_key);

-- Index for EPSS-based filtering
-- Improves: EPSS score range queries
CREATE INDEX IF NOT EXISTS ix_fvis_epss 
    ON fact_vulnerability_intelligence_snapshot (epss_score);

-- Composite index for ransomware flag
-- Improves: Ransomware-specific analysis
CREATE INDEX IF NOT EXISTS ix_fvis_ransomware 
    ON fact_vulnerability_intelligence_snapshot (ransomware_use_flag)
    WHERE ransomware_use_flag = 1;

-- Index for asset software inventory
-- Improves: Software version queries
CREATE INDEX IF NOT EXISTS ix_fasis_asset_software 
    ON fact_asset_software_inventory_snapshot (asset_key, software_key);

COMMENT ON INDEX ix_fvis_date_risk IS 'Composite index for date + risk band queries (improves time-series analysis).';
COMMENT ON INDEX ix_fave_date_asset IS 'Composite index for date + asset queries (improves exposure analysis).';
COMMENT ON INDEX ix_fvis_kev_flag IS 'Partial index for KEV-listed CVEs only (improves KEV-specific queries).';
COMMENT ON INDEX ix_fave_high_risk IS 'Partial index for high-risk exposures only (improves critical/high filtering).';
COMMENT ON INDEX ix_fave_remediation_status IS 'Index for remediation status and due date (improves overdue queries).';
COMMENT ON INDEX ix_cvss_severity IS 'Index for CVSS severity filtering (improves severity distribution).';
COMMENT ON INDEX ix_asset_env_criticality IS 'Composite index for environment and criticality (improves environment analysis).';
COMMENT ON INDEX ix_asset_department IS 'Index for department-based queries (improves department workload).';
COMMENT ON INDEX ix_asset_internet_exposed IS 'Partial index for internet-exposed assets only (improves exposure analysis).';
COMMENT ON INDEX ix_bridge_product IS 'Index for product-based queries (improves vendor/product analysis).';
COMMENT ON INDEX ix_bridge_cve IS 'Index for CVE-based product lookups (improves CVE → product mapping).';
COMMENT ON INDEX ix_bridge_cwe IS 'Index for CWE-based analysis (improves CWE frequency queries).';
COMMENT ON INDEX ix_fvis_assessment_date IS 'Index for date-based trend queries on vulnerability snapshot (improves time-series).';
COMMENT ON INDEX ix_fave_assessment_date IS 'Index for date-based trend queries on exposure (improves time-series).';
COMMENT ON INDEX ix_fvis_epss IS 'Index for EPSS-based filtering (improves EPSS score range queries).';
COMMENT ON INDEX ix_fvis_ransomware IS 'Partial index for ransomware flag only (improves ransomware analysis).';
COMMENT ON INDEX ix_fasis_asset_software IS 'Composite index for asset and software (improves software version queries).';
