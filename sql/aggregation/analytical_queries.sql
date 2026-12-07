/*
   analytical_queries.sql
   Aggregation queries for cybersecurity vulnerability intelligence analysis.
   Schema: project_reporting (views) and project_dw (base queries).

   Queries include:
   - Monthly risk trend (aggregations: COUNT, AVG, SUM)
   - Department workload analysis
   - Vendor/product risk analysis

   Run: psql -U postgres -d intel_dw -f sql/aggregation/analytical_queries.sql
*/

SET client_min_messages = warning;
SET search_path = project_reporting, project_dw;

-- Monthly Risk Trend
-- Monthly CVE publications and risk scores
SELECT 
    d.year_number,
    d.month_number,
    d.month_name,
    COUNT(DISTINCT f.cve_key) AS cves_published,
    AVG(f.vulnerability_risk_score) AS avg_risk_score,
    SUM(f.kev_listed_flag) AS kev_count
FROM fact_vulnerability_intelligence_snapshot f
JOIN dim_date d ON d.date_key = f.assessment_date_key
GROUP BY d.year_number, d.month_number, d.month_name
ORDER BY d.year_number, d.month_number;

-- Department Workload Analysis
-- Remediation workload by department
SELECT 
    a.department_name,
    COUNT(*) AS total_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name IN ('Critical', 'High')) AS high_priority_count,
    AVG(f.risk_priority_score) AS avg_exposure_score,
    SUM(CASE WHEN f.remediation_status = 'Open' THEN 1 ELSE 0 END) AS open_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
GROUP BY a.department_name
ORDER BY high_priority_count DESC;

-- Vendor/Product Risk Analysis
-- Vulnerability risk by vendor/product
SELECT 
    p.vendor_product_name,
    COUNT(DISTINCT b.cve_key) AS cve_count,
    AVG(cvss.base_score) AS avg_cvss_score,
    SUM(CASE WHEN s.kev_listed_flag = 1 THEN 1 ELSE 0 END) AS kev_count,
    RANK() OVER (ORDER BY COUNT(DISTINCT b.cve_key) DESC) AS risk_rank
FROM bridge_cve_product b
JOIN dim_product p ON p.product_key = b.product_key
JOIN dim_cve c ON c.cve_key = b.cve_key
JOIN dim_cvss cvss ON cvss.cvss_key = c.cvss_key
JOIN fact_vulnerability_intelligence_snapshot s ON s.cve_key = c.cve_key
WHERE c.is_current = true
GROUP BY p.vendor_product_name
ORDER BY cve_count DESC;

-- Asset Criticality Analysis
-- Exposure distribution by asset criticality level
SELECT 
    a.criticality_level,
    COUNT(DISTINCT a.asset_id) AS asset_count,
    COUNT(*) AS total_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name = 'Critical') AS critical_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name = 'High') AS high_exposures,
    AVG(f.risk_priority_score) AS avg_risk_score,
    SUM(f.kev_listed_flag) AS kev_exposures
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
GROUP BY a.criticality_level
ORDER BY 
    CASE a.criticality_level
        WHEN 'Critical' THEN 1
        WHEN 'High' THEN 2
        WHEN 'Medium' THEN 3
        WHEN 'Low' THEN 4
        ELSE 5
    END;

-- Environment Risk Distribution
-- Risk analysis by environment (Production, Staging, Development)
SELECT 
    a.environment,
    COUNT(DISTINCT a.asset_id) AS asset_count,
    COUNT(*) AS total_exposures,
    COUNT(*) FILTER (WHERE a.internet_exposed_flag = 1) AS internet_exposed_exposures,
    COUNT(*) FILTER (WHERE rb.risk_band_name IN ('Critical', 'High')) AS high_priority_exposures,
    AVG(f.risk_priority_score) AS avg_risk_score,
    SUM(CASE WHEN f.remediation_due_date < CURRENT_DATE THEN 1 ELSE 0 END) AS overdue_count
FROM fact_asset_vulnerability_exposure f
JOIN dim_asset a ON a.asset_key = f.asset_key
JOIN dim_risk_band rb ON rb.risk_band_key = f.risk_band_key
JOIN dim_date dd ON dd.date_key = f.remediation_due_date_key
GROUP BY a.environment
ORDER BY high_priority_exposures DESC;

-- EPSS Risk Distribution
-- Vulnerability distribution by EPSS score ranges
SELECT 
    CASE 
        WHEN epss_score >= 0.9 THEN 'Very High (>=0.9)'
        WHEN epss_score >= 0.7 THEN 'High (0.7-0.89)'
        WHEN epss_score >= 0.5 THEN 'Medium (0.5-0.69)'
        WHEN epss_score >= 0.3 THEN 'Low (0.3-0.49)'
        WHEN epss_score IS NOT NULL THEN 'Very Low (<0.3)'
        ELSE 'Unknown'
    END AS epss_range,
    COUNT(*) AS cve_count,
    AVG(cvss_base_score) AS avg_cvss_score,
    SUM(kev_listed_flag) AS kev_count,
    AVG(vulnerability_risk_score) AS avg_risk_score
FROM fact_vulnerability_intelligence_snapshot
GROUP BY 
    CASE 
        WHEN epss_score >= 0.9 THEN 'Very High (>=0.9)'
        WHEN epss_score >= 0.7 THEN 'High (0.7-0.89)'
        WHEN epss_score >= 0.5 THEN 'Medium (0.5-0.69)'
        WHEN epss_score >= 0.3 THEN 'Low (0.3-0.49)'
        WHEN epss_score IS NOT NULL THEN 'Very Low (<0.3)'
        ELSE 'Unknown'
    END
ORDER BY 
    CASE 
        WHEN epss_score >= 0.9 THEN 1
        WHEN epss_score >= 0.7 THEN 2
        WHEN epss_score >= 0.5 THEN 3
        WHEN epss_score >= 0.3 THEN 4
        WHEN epss_score IS NOT NULL THEN 5
        ELSE 6
    END;
