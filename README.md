# Security Sentinel Agent

A security analysis agent that identifies and analyzes vulnerabilities in GitHub repositories by combining GitHub Security Advisories with NVD (National Vulnerability Database) data, providing actionable insights and mitigation strategies.

## Workflow Description

The Security Sentinel Agent follows a systematic approach to security analysis:

1. **Repository Input**: Accepts a GitHub repository in the format `owner/repo` (e.g., `lodash/lodash`)

2. **GitHub Security Advisories**: Fetches security advisories from the GitHub API for the specified repository

3. **NVD Integration**: For each vulnerability with a CVE ID, queries the National Vulnerability Database (NVD) to retrieve detailed vulnerability information

4. **AI-Powered Analysis**: Uses OpenAI's GPT model (via LangChain) to:
   - Assess risk levels (Critical/High/Medium/Low)
   - Identify CI/CD pipeline impact
   - Generate specific mitigation strategies
   - Provide actionable recommendations

5. **Comprehensive Report**: Outputs a structured JSON report containing:
   - Overall risk assessment
   - Individual vulnerability details
   - Risk distribution statistics
   - Mitigation strategies and recommendations

## How to Run

### Prerequisites

- Python 3.9+
- OpenAI API key (get one at [platform.openai.com](https://platform.openai.com))

### Setup

1. **Clone or navigate to the project directory**

2. **Create and activate virtual environment**:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate  # Mac/Linux
   # or
   .venv\Scripts\activate  # Windows
   ```

3. **Install dependencies**:
   ```bash
   pip install langchain langchain-openai requests python-dotenv
   ```

4. **Configure environment variables**:
   - Create a `.env` file in the project root
   - Add your OpenAI API key:
     ```
     OPENAI_API_KEY=sk-your-actual-key-here
     ```

5. **Run the agent**:
   ```bash
   python agent.py
   ```

6. **Enter repository**: When prompted, enter a GitHub repository in the format `owner/repo` (e.g., `lodash/lodash` or `cloudbees/jenkins`)

### Example Output

The agent generates a JSON report with the following structure:

```json
{
  "repository": "lodash/lodash",
  "overall_risk_level": "High",
  "vulnerability_count": 3,
  "critical_count": 1,
  "high_count": 2,
  "vulnerabilities": [
    {
      "advisory_id": "GHSA-xxxx-xxxx-xxxx",
      "summary": "Prototype Pollution",
      "severity": "high",
      "cve_ids": ["CVE-2024-XXXX"],
      "analysis": {
        "risk_level": "High",
        "impact": "Potential security vulnerability in CI/CD pipeline dependencies",
        "mitigations": [
          "Update to latest version",
          "Review dependency tree"
        ],
        "recommendations": [
          "Implement automated dependency scanning",
          "Add security checks to CI/CD pipeline"
        ]
      }
    }
  ],
  "summary": {
    "total_vulnerabilities": 3,
    "risk_distribution": {
      "critical": 1,
      "high": 2,
      "medium": 0,
      "low": 0
    }
  }
}
```

## Assumptions and Limitations

### Assumptions

1. **GitHub API Access**: The agent assumes access to GitHub's security advisories API. Some repositories may require authentication or may not have public security advisories.

2. **NVD API Availability**: Relies on the NVD REST API being available and responsive. Rate limits may apply.

3. **OpenAI API**: Requires a valid OpenAI API key with sufficient credits. GPT-3.5-turbo is used by default (cost-effective option).

4. **Repository Format**: Expects input in `owner/repo` format (e.g., `lodash/lodash`).

### Limitations

1. **GitHub API Rate Limits**: Unauthenticated requests are limited. For production use, consider using a GitHub token.

2. **NVD Rate Limits**: NVD API has rate limiting. The agent processes one CVE at a time to minimize impact.

3. **Fallback Behavior**: If GitHub API is unavailable, the agent uses fallback methods that may not reflect actual repository vulnerabilities.

4. **CI/CD Focus**: While designed with CI/CD security in mind, the agent analyzes general repository vulnerabilities that may impact CI/CD pipelines.

5. **Real-time Data**: Vulnerability data depends on GitHub and NVD being up-to-date. There may be a delay in vulnerability reporting.

6. **Authentication**: Some private repositories or security advisories may require GitHub authentication tokens.

## Architecture

```
Repository Input
    ↓
GitHub Security Advisories API
    ↓
NVD API (CVE Details)
    ↓
OpenAI LLM (Analysis & Mitigation)
    ↓
Structured JSON Report
```

## Future Enhancements

- Support for GitHub authentication tokens
- Batch processing of multiple repositories
- Integration with CI/CD platforms (Jenkins, GitHub Actions)
- Automated remediation suggestions
- Historical vulnerability tracking
- Custom risk scoring algorithms
- Export to various formats (PDF, HTML, CSV)

## License

This project is provided as-is for demonstration purposes.

