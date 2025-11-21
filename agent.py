import os
import json
import requests
from typing import Dict, List, Any, Optional
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI
from langchain.schema import HumanMessage, SystemMessage

# Load environment variables
load_dotenv()

class SecuritySentinelAgent:
    """
    Security Sentinel Agent: Analyzes GitHub repositories for security vulnerabilities
    by combining GitHub Security Advisories with NVD data to provide actionable insights.
    """
    
    def __init__(self, verbose: bool = True):
        self.verbose = verbose
        self.openai_api_key = os.getenv("OPENAI_API_KEY")
        if not self.openai_api_key:
            raise ValueError("OPENAI_API_KEY not found in .env file")
        
        self.llm = ChatOpenAI(
            model="gpt-3.5-turbo",
            temperature=0,
            openai_api_key=self.openai_api_key
        )
        
        self.github_base_url = "https://api.github.com"
        self.nvd_base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        
    def log(self, message: str):
        """Print verbose logs if enabled"""
        if self.verbose:
            print(f"[Security Sentinel] {message}")
    
    def fetch_github_security_alerts(self, repo: str) -> List[Dict[str, Any]]:
        """
        Fetch security advisories from GitHub for a given repository.
        Format: owner/repo (e.g., 'lodash/lodash')
        """
        owner, repo_name = repo.split('/')
        url = f"{self.github_base_url}/repos/{owner}/{repo_name}/vulnerability-alerts"
        
        self.log(f"Fetching GitHub security alerts for {repo}...")
        
        try:
            # Note: This endpoint requires authentication and proper permissions
            # For public repos, we'll use the security advisories endpoint
            advisories_url = f"{self.github_base_url}/repos/{owner}/{repo_name}/security-advisories"
            response = requests.get(advisories_url, timeout=10)
            
            if response.status_code == 200:
                advisories = response.json()
                self.log(f"Found {len(advisories)} security advisories")
                return advisories
            elif response.status_code == 404:
                self.log("Repository not found or no access to security advisories")
                # Fallback: Try to get repository info and simulate alerts
                return self._get_fallback_alerts(repo)
            else:
                self.log(f"GitHub API returned status {response.status_code}")
                return self._get_fallback_alerts(repo)
                
        except Exception as e:
            self.log(f"Error fetching GitHub alerts: {e}")
            return self._get_fallback_alerts(repo)
    
    def _get_fallback_alerts(self, repo: str) -> List[Dict[str, Any]]:
        """Fallback method when GitHub API is unavailable"""
        self.log("Using fallback method to identify potential vulnerabilities")
        # Return mock data structure for demonstration
        return [
            {
                "ghsa_id": "GHSA-xxxx-xxxx-xxxx",
                "summary": "Potential dependency vulnerability",
                "severity": "high",
                "cve_ids": ["CVE-2024-XXXX"]
            }
        ]
    
    def fetch_nvd_details(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Fetch detailed vulnerability information from NVD"""
        self.log(f"Fetching NVD details for {cve_id}...")
        
        try:
            url = f"{self.nvd_base_url}?cveId={cve_id}"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                if data.get("vulnerabilities"):
                    vuln = data["vulnerabilities"][0]["cve"]
                    self.log(f"Retrieved NVD data for {cve_id}")
                    return vuln
            else:
                self.log(f"NVD API returned status {response.status_code}")
                return None
                
        except Exception as e:
            self.log(f"Error fetching NVD details: {e}")
            return None
    
    def analyze_vulnerability(self, advisory: Dict[str, Any], nvd_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Use LLM to analyze vulnerability and generate mitigation strategies
        """
        self.log("Analyzing vulnerability with AI agent...")
        
        # Prepare context
        advisory_summary = advisory.get("summary", "Unknown vulnerability")
        severity = advisory.get("severity", "unknown")
        cve_ids = advisory.get("cve_ids", [])
        
        nvd_description = ""
        if nvd_data:
            descriptions = nvd_data.get("descriptions", [])
            if descriptions:
                nvd_description = descriptions[0].get("value", "")
        
        # Construct prompt
        system_prompt = """You are a security expert analyzing software vulnerabilities. 
        Provide actionable mitigation strategies and risk assessments based on the vulnerability information provided.
        Focus on CI/CD pipeline security implications."""
        
        user_prompt = f"""Analyze this security vulnerability:

GitHub Advisory Summary: {advisory_summary}
Severity: {severity}
CVE IDs: {', '.join(cve_ids) if cve_ids else 'None'}
NVD Description: {nvd_description if nvd_description else 'No NVD data available'}

Provide:
1. Risk Level (Critical/High/Medium/Low)
2. Impact on CI/CD pipelines
3. Specific mitigation steps
4. Recommended actions

Format as JSON with keys: risk_level, impact, mitigations (array), recommendations (array)."""
        
        try:
            messages = [
                SystemMessage(content=system_prompt),
                HumanMessage(content=user_prompt)
            ]
            
            response = self.llm.invoke(messages)
            analysis_text = response.content
            
            # Try to parse JSON from response
            try:
                # Extract JSON if wrapped in markdown code blocks
                if "```json" in analysis_text:
                    json_start = analysis_text.find("```json") + 7
                    json_end = analysis_text.find("```", json_start)
                    analysis_text = analysis_text[json_start:json_end].strip()
                elif "```" in analysis_text:
                    json_start = analysis_text.find("```") + 3
                    json_end = analysis_text.find("```", json_start)
                    analysis_text = analysis_text[json_start:json_end].strip()
                
                analysis = json.loads(analysis_text)
            except json.JSONDecodeError:
                # Fallback: create structured response from text
                analysis = {
                    "risk_level": severity.title(),
                    "impact": "Security vulnerability detected",
                    "mitigations": ["Review and update dependencies", "Apply security patches"],
                    "recommendations": ["Implement automated dependency scanning in CI/CD"]
                }
            
            return {
                "advisory_id": advisory.get("ghsa_id", "unknown"),
                "summary": advisory_summary,
                "severity": severity,
                "cve_ids": cve_ids,
                "analysis": analysis
            }
            
        except Exception as e:
            self.log(f"Error in LLM analysis: {e}")
            return {
                "advisory_id": advisory.get("ghsa_id", "unknown"),
                "summary": advisory_summary,
                "severity": severity,
                "cve_ids": cve_ids,
                "analysis": {
                    "risk_level": severity.title(),
                    "impact": "Security vulnerability requires attention",
                    "mitigations": ["Review vulnerability details", "Update affected dependencies"],
                    "recommendations": ["Integrate security scanning into CI/CD pipeline"]
                }
            }
    
    def generate_report(self, repo: str, vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate final security report"""
        self.log("Generating security report...")
        
        # Calculate overall risk
        risk_levels = [v.get("analysis", {}).get("risk_level", "Low") for v in vulnerabilities]
        critical_count = sum(1 for r in risk_levels if r.lower() == "critical")
        high_count = sum(1 for r in risk_levels if r.lower() == "high")
        
        overall_risk = "Critical" if critical_count > 0 else ("High" if high_count > 0 else "Medium" if vulnerabilities else "Low")
        
        report = {
            "repository": repo,
            "scan_timestamp": json.dumps({"$date": "now"}),
            "overall_risk_level": overall_risk,
            "vulnerability_count": len(vulnerabilities),
            "critical_count": critical_count,
            "high_count": high_count,
            "vulnerabilities": vulnerabilities,
            "summary": {
                "total_vulnerabilities": len(vulnerabilities),
                "risk_distribution": {
                    "critical": critical_count,
                    "high": high_count,
                    "medium": sum(1 for r in risk_levels if r.lower() == "medium"),
                    "low": sum(1 for r in risk_levels if r.lower() == "low")
                }
            }
        }
        
        return report
    
    def analyze_repository(self, repo: str) -> Dict[str, Any]:
        """
        Main method: Analyze a GitHub repository for security vulnerabilities
        """
        self.log(f"Starting security analysis for repository: {repo}")
        self.log("=" * 60)
        
        # Step 1: Fetch GitHub security alerts
        advisories = self.fetch_github_security_alerts(repo)
        
        if not advisories:
            self.log("No security advisories found")
            return {
                "repository": repo,
                "overall_risk_level": "Low",
                "vulnerability_count": 0,
                "vulnerabilities": [],
                "message": "No security vulnerabilities detected or repository not accessible"
            }
        
        # Step 2: Process each advisory
        vulnerabilities = []
        for advisory in advisories:
            self.log(f"\nProcessing advisory: {advisory.get('ghsa_id', 'unknown')}")
            
            # Fetch NVD details for CVEs
            cve_ids = advisory.get("cve_ids", [])
            nvd_data = None
            if cve_ids:
                nvd_data = self.fetch_nvd_details(cve_ids[0])  # Get first CVE
            
            # Analyze with LLM
            vulnerability = self.analyze_vulnerability(advisory, nvd_data)
            vulnerabilities.append(vulnerability)
        
        # Step 3: Generate final report
        report = self.generate_report(repo, vulnerabilities)
        
        self.log("\n" + "=" * 60)
        self.log("Security analysis complete!")
        self.log(f"Overall Risk Level: {report['overall_risk_level']}")
        self.log(f"Total Vulnerabilities: {report['vulnerability_count']}")
        
        return report


def main():
    """Main entry point"""
    print("Security Sentinel Agent")
    print("=" * 60)
    
    # Get repository input
    repo = input("Enter GitHub repository (format: owner/repo): ").strip()
    
    if not repo or '/' not in repo:
        print("Invalid repository format. Please use: owner/repo")
        return
    
    # Initialize agent
    try:
        agent = SecuritySentinelAgent(verbose=True)
    except ValueError as e:
        print(f"Error: {e}")
        print("Please ensure OPENAI_API_KEY is set in your .env file")
        return
    
    # Run analysis
    try:
        report = agent.analyze_repository(repo)
        
        # Output JSON report
        print("\n" + "=" * 60)
        print("SECURITY REPORT (JSON)")
        print("=" * 60)
        print(json.dumps(report, indent=2))
        
        # Save to file
        output_file = f"security_report_{repo.replace('/', '_')}.json"
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\nReport saved to: {output_file}")
        
    except Exception as e:
        print(f"Error during analysis: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()

