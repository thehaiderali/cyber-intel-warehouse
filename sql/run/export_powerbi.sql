/*
   export_powerbi.sql
   Export all dimension, bridge, and fact tables to CSV for Power BI.
   Also exports reporting views for validation.

   Usage:
   psql -U postgres -d intel_dw -v out_dir=C:/path/to/output -f sql/run/export_powerbi.sql

   The output directory will be created with two subfolders:
   - model/      : Star schema tables (dimensions, bridges, facts)
   - reporting/  : Reporting views (Q1-Q12, KPIs, trends)
*/

SET client_min_messages = warning;

-- Verify out_dir variable is set
DO $$
BEGIN
    IF :'out_dir' = '' THEN
        RAISE EXCEPTION 'Usage: psql -U postgres -d intel_dw -v out_dir=/path/to/output -f sql/run/export_powerbi.sql';
    END IF;
END $$;

\echo Exporting dimensions...

-- dim_date (exclude unknown member -1 for Power BI date table)
\copy (SELECT * FROM project_dw.dim_date WHERE date_key != -1 ORDER BY date_key) TO :'out_dir'/model/dim_date.csv CSV HEADER

\copy (SELECT * FROM project_dw.dim_cve ORDER BY cve_key) TO :'out_dir'/model/dim_cve.csv CSV HEADER
\copy (SELECT * FROM project_dw.dim_asset ORDER BY asset_key) TO :'out_dir'/model/dim_asset.csv CSV HEADER
\copy (SELECT * FROM project_dw.dim_cvss ORDER BY cvss_key) TO :'out_dir'/model/dim_cvss.csv CSV HEADER
\copy (SELECT * FROM project_dw.dim_cwe ORDER BY cwe_key) TO :'out_dir'/model/dim_cwe.csv CSV HEADER
\copy (SELECT * FROM project_dw.dim_product ORDER BY product_key) TO :'out_dir'/model/dim_product.csv CSV HEADER
\copy (SELECT * FROM project_dw.dim_software ORDER BY software_key) TO :'out_dir'/model/dim_software.csv CSV HEADER
\copy (SELECT * FROM project_dw.dim_kev_status ORDER BY kev_status_key) TO :'out_dir'/model/dim_kev_status.csv CSV HEADER
\copy (SELECT * FROM project_dw.dim_risk_band ORDER BY risk_band_key) TO :'out_dir'/model/dim_risk_band.csv CSV HEADER

\echo Exporting bridge tables...

\copy (SELECT * FROM project_dw.bridge_cve_product ORDER BY cve_product_key) TO :'out_dir'/model/bridge_cve_product.csv CSV HEADER
\copy (SELECT * FROM project_dw.bridge_cve_cwe ORDER BY cve_key, cwe_key) TO :'out_dir'/model/bridge_cve_cwe.csv CSV HEADER
\copy (SELECT * FROM project_dw.bridge_product_software_map ORDER BY product_software_map_key) TO :'out_dir'/model/bridge_product_software_map.csv CSV HEADER

\echo Exporting fact tables...

\copy (SELECT * FROM project_dw.fact_vulnerability_intelligence_snapshot ORDER BY assessment_date_key, cve_key) TO :'out_dir'/model/fact_vulnerability_intelligence_snapshot.csv CSV HEADER
\copy (SELECT * FROM project_dw.fact_asset_software_inventory_snapshot ORDER BY snapshot_date_key, asset_key, software_key) TO :'out_dir'/model/fact_asset_software_inventory_snapshot.csv CSV HEADER
\copy (SELECT * FROM project_dw.fact_asset_vulnerability_exposure ORDER BY assessment_date_key, cve_key, asset_key, software_key) TO :'out_dir'/model/fact_asset_vulnerability_exposure.csv CSV HEADER

\echo Exporting reporting views...

\copy (SELECT * FROM project_reporting.vw_q01_cve_risk_ranking ORDER BY risk_rank) TO :'out_dir'/reporting/q01_cve_risk_ranking.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q02_critical_high_cves ORDER BY cvss_base_score DESC) TO :'out_dir'/reporting/q02_critical_high_cves.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q03_top_epss ORDER BY epss_rank) TO :'out_dir'/reporting/q03_top_epss.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q04_kev_cves ORDER BY kev_date_added) TO :'out_dir'/reporting/q04_kev_cves.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q05_kev_remediation_due ORDER BY days_to_kev_due_date) TO :'out_dir'/reporting/q05_kev_remediation_due.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q06_severity_distribution ORDER BY cvss_severity) TO :'out_dir'/reporting/q06_severity_distribution.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q07_vendor_product_cves ORDER BY product_rank) TO :'out_dir'/reporting/q07_vendor_product_cves.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q08_cwe_high_risk ORDER BY high_risk_cve_count DESC) TO :'out_dir'/reporting/q08_cwe_high_risk.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q09_publication_kev_trend ORDER BY year_number, quarter_number, month_number) TO :'out_dir'/reporting/q09_publication_kev_trend.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q10_ransomware_kev ORDER BY cvss_base_score DESC) TO :'out_dir'/reporting/q10_ransomware_kev.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q11_asset_exposure ORDER BY exposure_rank) TO :'out_dir'/reporting/q11_asset_exposure.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_q12_remediation_workload ORDER BY dimension, member) TO :'out_dir'/reporting/q12_remediation_workload.csv CSV HEADER

\copy (SELECT * FROM project_reporting.vw_kpi_summary) TO :'out_dir'/reporting/kpi_summary.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_daily_risk_trend ORDER BY assessment_date) TO :'out_dir'/reporting/daily_risk_trend.csv CSV HEADER

\echo Exporting new aggregation views...

\copy (SELECT * FROM project_reporting.vw_monthly_risk_trend ORDER BY year_number, month_number) TO :'out_dir'/reporting/monthly_risk_trend.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_department_analysis ORDER BY priority_rank) TO :'out_dir'/reporting/department_analysis.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_vendor_product_risk ORDER BY vulnerability_rank) TO :'out_dir'/reporting/vendor_product_risk.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_olap_workload_hierarchy ORDER BY level1, level2, asset_owner) TO :'out_dir'/reporting/olap_workload_hierarchy.csv CSV HEADER
\copy (SELECT * FROM project_reporting.vw_olap_exposure_matrix ORDER BY risk_band, criticality, environment) TO :'out_dir'/reporting/olap_exposure_matrix.csv CSV HEADER

\echo Export complete!
\echo Model files: :'out_dir'/model/
\echo Reporting files: :'out_dir'/reporting/
