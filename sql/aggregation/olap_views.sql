/*
   olap_views.sql
   Additional reporting views for OLAP analysis in project_reporting schema.
   These views extend the existing Q1-Q12 views with time-series and aggregation views.

   Views:
   - vw_monthly_risk_trend: Monthly CVE publications with growth rates
   - vw_department_analysis: Department workload and priority ranking
   - vw_vendor_product_risk: Vendor/product vulnerability analysis

   Run: psql -U postgres -d intel_dw -f sql/aggregation/olap_views.sql
*/

SET client_min_messages = warning;
SET search_path = project_reporting, project_dw;

DROP VIEW IF EXISTS vw_monthly_risk_trend, vw_department_analysis, vw_vendor_product_risk CASCADE;

-- vw_monthly_risk_trend
-- Monthly CVE publications with risk metrics and growth rates
CREATE VIEW vw_monthly_risk_trend AS
SELECT 
    d.year_number,
    d.quarter_number,
    d.month_number,
    d.month_name,
    COUNT(DISTINCT f.cve_key) AS cves_published,
    AVG(f.vulnerability_risk_score) AS avg_risk_score,
    SUM(f.kev_listed_flag) AS kev_count,
    AVG(f.epss_score) AS avg_epss_score,
    LAG(AVG(f.vulnerability_risk_score)) OVER (ORDER BY d.year_number, d.month_number) AS prev_month_risk,
    ROUND(
        (AVG(f.vulnerability_risk_score) - LAG(AVG(f.vulnerability_risk_score)) OVER (ORDER BY d.year_number, d.month_number)) /
        NULLIF(LAG(AVG(f.vulnerability_risk_score)) OVER (ORDER BY d.year_number, d.month_number), 0) * 100, 2
    ) AS risk_growth_pct,
    LAG(COUNT(DISTINCT f.cve_key)) OVER (ORDER BY d.year_number, d.month_number) AS prev_month_cves,
    ROUND(
        (COUNT(DISTINCT f.cve_key) - LAG(COUNT(DISTINCT f.cve_key)) OVER (ORDER BY d.year_number, d.month_number)) /
        NULLIF(LAG(COUNT(DISTINCT f.cve_key)) OVER (ORDER BY d.year_number, d.month_number), 0) * 100, 2
    ) AS cve_growth_pct
FROM fact_vulnerability_intelligence_snapshot f
JOIN dim_date d ON d.date_key = f.assessment_date_key
GROUP BY d.year_number, d.quarter_number, d.month_number, d.month_name
ORDER BY d.year_number, d.month_number;

COMMENT ON VIEW vw_monthly_risk_trend IS 'Monthly CVE publications with risk metrics and month-over-month growth rates.';

-- vw_department_analysis
-- Department workload analysis with priority ranking
CREATE VIEW vw_department_analysis AS
SELECT 
    a.department_name,
    COUNT(DISTINCT a.asset_id) AS total_assets,
    COUNT(*) AS total_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name = 'Critical') AS critical_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name = 'High') AS high_exposures,
    COUNT(*) FILTER (WHERE f.kev_listed_flag = 1) AS kev_exposures,
    AVG(f.risk_priority_score) AS avg_exposure_score,
    SUM(CASE WHEN f.remediation_status = 'Open' THEN 1 ELSE 0 END) AS open_count,
    SUM(CASE WHEN f.remediation_status = 'In Progress' THEN 1 ELSE 0 END) AS in_progress_count,
    SUM(CASE WHEN f.remediation_due_date < CURRENT_DATE THEN 1 ELSE 0 END) AS overdue_count,
    COUNT(DISTINCT a.asset_owner) AS unique_owners,
    RANK() OVER (ORDER BY COUNT(*) FILTER (WHERE rb.risk_band_name IN ('Critical', 'High')) DESC) AS priority_rank
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
JOIN dim_date dd ON dd.date_key = f.remediation_due_date_key
GROUP BY a.department_name
ORDER BY priority_rank;

COMMENT ON VIEW vw_department_analysis IS 'Department workload analysis with exposure counts, priority ranking, and remediation status.';

-- vw_vendor_product_risk
-- Vendor/product vulnerability risk analysis
CREATE VIEW vw_vendor_product_risk AS
SELECT 
    p.source_vendor_name AS vendor,
    p.source_product_name AS product,
    p.vendor_product_name,
    COUNT(DISTINCT b.cve_key) AS total_cves,
    COUNT(DISTINCT b.cve_key) FILTER (WHERE cv.base_severity = 'CRITICAL') AS critical_cves,
    COUNT(DISTINCT b.cve_key) FILTER (WHERE cv.base_severity = 'HIGH') AS high_cves,
    COUNT(DISTINCT b.cve_key) FILTER (WHERE cv.base_severity IN ('CRITICAL', 'HIGH')) AS critical_high_cves,
    AVG(cv.base_score) AS avg_cvss_score,
    SUM(CASE WHEN s.kev_listed_flag = 1 THEN 1 ELSE 0 END) AS kev_count,
    AVG(s.epss_score) AS avg_epss_score,
    AVG(s.vulnerability_risk_score) AS avg_risk_score,
    COUNT(DISTINCT f.asset_key) AS affected_assets,
    RANK() OVER (ORDER BY COUNT(DISTINCT b.cve_key) DESC) AS vulnerability_rank
FROM bridge_cve_product b
JOIN dim_product p ON p.product_key = b.product_key
JOIN dim_cve c ON c.cve_key = b.cve_key
JOIN dim_cvss cv ON cv.cvss_key = c.cvss_key
JOIN fact_vulnerability_intelligence_snapshot s ON s.cve_key = c.cve_key
LEFT JOIN fact_asset_vulnerability_exposure f ON f.cve_key = c.cve_key
WHERE c.is_current = true
GROUP BY p.source_vendor_name, p.source_product_name, p.vendor_product_name
ORDER BY vulnerability_rank;

COMMENT ON VIEW vw_vendor_product_risk IS 'Vendor/product vulnerability analysis with CVE counts, severity distribution, and affected assets.';

-- vw_olap_workload_hierarchy
-- ROLLUP-based view for workload distribution with subtotals
CREATE VIEW vw_olap_workload_hierarchy AS
SELECT 
    CASE 
        WHEN GROUPING(a.environment) = 1 AND GROUPING(a.department_name) = 1 THEN 'GRAND TOTAL'
        WHEN GROUPING(a.department_name) = 1 THEN a.environment || ' TOTAL'
        WHEN GROUPING(a.environment) = 1 THEN a.department_name || ' TOTAL'
        ELSE a.environment
    END AS level1,
    CASE 
        WHEN GROUPING(a.department_name) = 1 THEN 'ALL'
        ELSE a.department_name
    END AS level2,
    a.asset_owner,
    COUNT(*) AS exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name IN ('Critical', 'High')) AS high_priority,
    AVG(f.risk_priority_score) AS avg_risk_score,
    SUM(f.kev_listed_flag) AS kev_count,
    SUM(CASE WHEN f.remediation_due_date < CURRENT_DATE THEN 1 ELSE 0 END) AS overdue_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
JOIN dim_date dd ON dd.date_key = f.remediation_due_date_key
GROUP BY ROLLUP (a.environment, a.department_name, a.asset_owner);

COMMENT ON VIEW vw_olap_workload_hierarchy IS 'ROLLUP-based workload distribution with environment → department → owner hierarchy and subtotals.';

-- vw_olap_exposure_matrix
-- CUBE-based view for multi-dimensional exposure analysis
CREATE VIEW vw_olap_exposure_matrix AS
SELECT 
    COALESCE(rb.risk_band_name, 'ALL') AS risk_band,
    COALESCE(a.criticality_level, 'ALL') AS criticality,
    COALESCE(a.environment, 'ALL') AS environment,
    COUNT(*) AS exposure_count,
    SUM(f.kev_listed_flag) AS kev_count,
    AVG(f.risk_priority_score) AS avg_score,
    COUNT(*) FILTER (WHERE a.internet_exposed_flag = 1) AS internet_exposed_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
GROUP BY CUBE (rb.risk_band_name, a.criticality_level, a.environment);

COMMENT ON VIEW vw_olap_exposure_matrix IS 'CUBE-based exposure analysis across risk band, criticality, and environment dimensions with all combinations.';
