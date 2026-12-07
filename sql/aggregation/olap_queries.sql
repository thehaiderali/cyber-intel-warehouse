/*
   olap_queries.sql
   OLAP queries using ROLLUP and CUBE for multi-dimensional analysis.
   Schema: project_dw (base queries).

   Queries include:
   - ROLLUP: Hierarchical analysis (Environment → Department → Asset Owner)
   - CUBE: Multi-dimensional analysis (Risk Band × Criticality × Environment)
   - CUBE: Vulnerability prioritization matrix (CVSS × KEV × Ransomware)

   Run: psql -U postgres -d intel_dw -f sql/aggregation/olap_queries.sql
*/

SET client_min_messages = warning;
SET search_path = project_dw;

-- ROLLUP Query - Hierarchical Workload Analysis
-- Hierarchy: Environment → Department → Asset Owner
-- Produces subtotals at each level and a grand total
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
GROUP BY ROLLUP (a.environment, a.department_name, a.asset_owner)
ORDER BY 
    CASE WHEN GROUPING(a.environment) = 1 THEN 1 ELSE 0 END,
    a.environment,
    CASE WHEN GROUPING(a.department_name) = 1 THEN 1 ELSE 0 END,
    a.department_name,
    a.asset_owner;

-- CUBE Query - Multi-dimensional Exposure Analysis
-- Risk Band × Criticality Level × Environment
-- Produces all combinations of dimensions with subtotals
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
GROUP BY CUBE (rb.risk_band_name, a.criticality_level, a.environment)
ORDER BY 
    CASE WHEN rb.risk_band_name IS NULL THEN 1 ELSE 0 END,
    rb.priority_rank,
    a.criticality_level,
    a.environment;

-- CUBE Query - Vulnerability Prioritization Matrix
-- CVSS Severity × Ransomware Status × KEV Status
SELECT 
    COALESCE(cv.base_severity, 'ALL') AS cvss_severity,
    COALESCE(ks.known_ransomware_use, 'ALL') AS ransomware_status,
    COALESCE(CASE WHEN f.kev_listed_flag = 1 THEN 'KEV Listed' ELSE 'Not KEV' END, 'ALL') AS kev_status,
    COUNT(*) AS cve_count,
    AVG(f.vulnerability_risk_score) AS avg_risk_score,
    AVG(f.epss_score) AS avg_epss,
    COUNT(*) FILTER (WHERE f.ransomware_use_flag = 1) AS ransomware_cves
FROM fact_vulnerability_intelligence_snapshot f
JOIN dim_cvss cv ON cv.cvss_key = f.cvss_key
JOIN dim_kev_status ks ON ks.kev_status_key = f.kev_status_key
GROUP BY CUBE (cv.base_severity, ks.known_ransomware_use, f.kev_listed_flag)
ORDER BY 
    CASE WHEN cv.base_severity IS NULL THEN 1 ELSE 0 END,
    cv.base_severity DESC,
    f.kev_listed_flag DESC,
    ks.known_ransomware_use;

-- ROLLUP Query - Time Series Analysis
-- Year → Quarter → Month → CVE Publications
SELECT 
    CASE 
        WHEN GROUPING(d.year_number) = 1 THEN 'ALL TIME'
        ELSE d.year_number::TEXT
    END AS year,
    CASE 
        WHEN GROUPING(d.quarter_number) = 1 THEN 'ALL'
        ELSE 'Q' || d.quarter_number
    END AS quarter,
    CASE 
        WHEN GROUPING(d.month_number) = 1 THEN 'ALL'
        ELSE d.month_name
    END AS month,
    COUNT(DISTINCT c.cve_id) AS cves_published,
    COUNT(DISTINCT c.cve_id) FILTER (WHERE cv.base_severity IN ('CRITICAL', 'HIGH')) AS critical_high_cves,
    AVG(cv.base_score) AS avg_cvss_score
FROM dim_cve c
JOIN dim_date d ON d.date_key = c.published_date_key
JOIN dim_cvss cv ON cv.cvss_key = c.cvss_key
WHERE c.is_current = true
GROUP BY ROLLUP (d.year_number, d.quarter_number, d.month_number, d.month_name)
ORDER BY 
    CASE WHEN GROUPING(d.year_number) = 1 THEN 1 ELSE 0 END,
    d.year_number,
    CASE WHEN GROUPING(d.quarter_number) = 1 THEN 1 ELSE 0 END,
    d.quarter_number,
    CASE WHEN GROUPING(d.month_number) = 1 THEN 1 ELSE 0 END,
    d.month_number;

-- ROLLUP Query - Vendor/Product/Software Hierarchy
-- Vendor → Product → CVE Count
SELECT 
    CASE 
        WHEN GROUPING(p.source_vendor_name) = 1 THEN 'ALL VENDORS'
        ELSE p.source_vendor_name
    END AS vendor,
    CASE 
        WHEN GROUPING(p.source_product_name) = 1 THEN 'ALL PRODUCTS'
        ELSE p.source_product_name
    END AS product,
    COUNT(DISTINCT b.cve_key) AS cve_count,
    COUNT(DISTINCT b.cve_key) FILTER (WHERE cv.base_severity = 'CRITICAL') AS critical_cves,
    AVG(cv.base_score) AS avg_cvss_score
FROM bridge_cve_product b
JOIN dim_product p ON p.product_key = b.product_key
JOIN dim_cve c ON c.cve_key = b.cve_key
JOIN dim_cvss cv ON cv.cvss_key = c.cvss_key
WHERE c.is_current = true
GROUP BY ROLLUP (p.source_vendor_name, p.source_product_name)
ORDER BY 
    CASE WHEN GROUPING(p.source_vendor_name) = 1 THEN 1 ELSE 0 END,
    p.source_vendor_name,
    CASE WHEN GROUPING(p.source_product_name) = 1 THEN 1 ELSE 0 END,
    p.source_product_name;

-- CUBE Query - Asset Analysis Matrix
-- Environment × Criticality × Exposure Level
SELECT 
    COALESCE(a.environment, 'ALL') AS environment,
    COALESCE(a.criticality_level, 'ALL') AS criticality,
    COALESCE(a.exposure_level, 'ALL') AS exposure_level,
    COUNT(DISTINCT a.asset_id) AS asset_count,
    COUNT(*) AS exposure_count,
    COUNT(*) FILTER (WHERE rb.risk_band_name = 'Critical') AS critical_exposures,
    AVG(f.risk_priority_score) AS avg_risk_score
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
GROUP BY CUBE (a.environment, a.criticality_level, a.exposure_level)
ORDER BY 
    CASE WHEN a.environment IS NULL THEN 1 ELSE 0 END,
    a.environment,
    a.criticality_level,
    a.exposure_level;
