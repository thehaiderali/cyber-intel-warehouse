/*
   run_explain_analyze.sql
   Run EXPLAIN ANALYZE before and after creating optimization indexes.
   Saves results to a temporary table for comparison.

   Usage:
   psql -U postgres -d intel_dw -f sql/aggregation/run_explain_analyze.sql > reports/explain_analyze_results.txt

   This script:
   1. Runs EXPLAIN ANALYZE on representative queries (BEFORE indexes)
   2. Creates the optimization indexes
   3. Runs EXPLAIN ANALYZE on the same queries (AFTER indexes)
   4. Outputs comparison to stdout
*/

SET client_min_messages = warning;
SET search_path = project_dw;

\echo =====================================================
\echo EXPLAIN ANALYZE - BEFORE CREATING INDEXES
\echo =====================================================
\echo

-- Query 1: High-risk exposures with risk band filter
\echo Query 1: High-risk exposures with risk band filter
\echo -------------------------------------------------
EXPLAIN ANALYZE
SELECT COUNT(*) AS high_risk_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
WHERE rb.risk_band_name IN ('Critical', 'High')
AND f.assessment_date_key = (SELECT MAX(date_key) FROM dim_date);

\echo

-- Query 2: Monthly risk trend with date aggregation
\echo Query 2: Monthly risk trend with date aggregation
\echo -------------------------------------------------
EXPLAIN ANALYZE
SELECT 
    d.year_number,
    d.month_number,
    COUNT(DISTINCT f.cve_key) AS cves_published,
    AVG(f.vulnerability_risk_score) AS avg_risk_score
FROM fact_vulnerability_intelligence_snapshot f
JOIN dim_date d ON d.date_key = f.assessment_date_key
GROUP BY d.year_number, d.month_number
ORDER BY d.year_number, d.month_number;

\echo

-- Query 3: Department workload analysis
\echo Query 3: Department workload analysis
\echo --------------------------------------
EXPLAIN ANALYZE
SELECT 
    a.department_name,
    COUNT(*) AS total_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name IN ('Critical', 'High')) AS high_priority_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
GROUP BY a.department_name
ORDER BY high_priority_count DESC;

\echo

-- Query 4: KEV-listed CVEs
\echo Query 4: KEV-listed CVEs
\echo ------------------------
EXPLAIN ANALYZE
SELECT COUNT(*) AS kev_count
FROM fact_vulnerability_intelligence_snapshot
WHERE kev_listed_flag = 1;

\echo

-- Query 5: Vendor/product CVE count
\echo Query 5: Vendor/product CVE count
\echo ---------------------------------
EXPLAIN ANALYZE
SELECT 
    p.vendor_product_name,
    COUNT(DISTINCT b.cve_key) AS cve_count
FROM bridge_cve_product b
JOIN dim_product p ON p.product_key = b.product_key
JOIN dim_cve c ON c.cve_key = b.cve_key
WHERE c.is_current = true
GROUP BY p.vendor_product_name
ORDER BY cve_count DESC
LIMIT 10;

\echo

\echo =====================================================
\echo CREATING OPTIMIZATION INDEXES
\echo =====================================================
\echo

\i sql/aggregation/create_optimization_indexes.sql

\echo
\echo =====================================================
\echo EXPLAIN ANALYZE - AFTER CREATING INDEXES
\echo =====================================================
\echo

-- Query 1: High-risk exposures with risk band filter
\echo Query 1: High-risk exposures with risk band filter
\echo -------------------------------------------------
EXPLAIN ANALYZE
SELECT COUNT(*) AS high_risk_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
WHERE rb.risk_band_name IN ('Critical', 'High')
AND f.assessment_date_key = (SELECT MAX(date_key) FROM dim_date);

\echo

-- Query 2: Monthly risk trend with date aggregation
\echo Query 2: Monthly risk trend with date aggregation
\echo -------------------------------------------------
EXPLAIN ANALYZE
SELECT 
    d.year_number,
    d.month_number,
    COUNT(DISTINCT f.cve_key) AS cves_published,
    AVG(f.vulnerability_risk_score) AS avg_risk_score
FROM fact_vulnerability_intelligence_snapshot f
JOIN dim_date d ON d.date_key = f.assessment_date_key
GROUP BY d.year_number, d.month_number
ORDER BY d.year_number, d.month_number;

\echo

-- Query 3: Department workload analysis
\echo Query 3: Department workload analysis
\echo --------------------------------------
EXPLAIN ANALYZE
SELECT 
    a.department_name,
    COUNT(*) AS total_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name IN ('Critical', 'High')) AS high_priority_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
GROUP BY a.department_name
ORDER BY high_priority_count DESC;

\echo

-- Query 4: KEV-listed CVEs
\echo Query 4: KEV-listed CVEs
\echo ------------------------
EXPLAIN ANALYZE
SELECT COUNT(*) AS kev_count
FROM fact_vulnerability_intelligence_snapshot
WHERE kev_listed_flag = 1;

\echo

-- Query 5: Vendor/product CVE count
\echo Query 5: Vendor/product CVE count
\echo ---------------------------------
EXPLAIN ANALYZE
SELECT 
    p.vendor_product_name,
    COUNT(DISTINCT b.cve_key) AS cve_count
FROM bridge_cve_product b
JOIN dim_product p ON p.product_key = b.product_key
JOIN dim_cve c ON c.cve_key = b.cve_key
WHERE c.is_current = true
GROUP BY p.vendor_product_name
ORDER BY cve_count DESC
LIMIT 10;

\echo

\echo =====================================================
\echo ANALYSIS COMPLETE
\echo =====================================================
\echo Check the output file for before/after comparison
