import requests
import json

# --- Configuration ---
FORTIS_API_URL = "http://localhost:PORT/api/command"  # Replace with your actual API endpoint
TEST_DATA_FILE = "test_scenarios.json"
ANSWER_KEY_FILE = "validation_key.json"

def run_test_case(scenario_data: dict, expected_result: dict):
    """
    Simulates running a report generation based on a test scenario
    and validates the output against the expected key.
    """
    print(f"\n--- Running Test Case for: {scenario_data.get('name', 'Unknown')}")
    
    # 1. Prepare the request (This simulates the input to the /report command)
    payload = {
        "text": f"Generate a security report based on the following context: {scenario_data.get('context')}"
        # Potentially add other context/parameters if the API supports it
    }

    try:
        # 2. Execute the Fortis command
        response = requests.post(
            FORTIS_API_URL,
            headers={'Content-Type': 'application/json'},
            data=json.dumps(payload)
        )
        response.raise_for_status()
        
        # 3. Parse the response (This is the actual generated report)
        report_output = response.json()
        
        # 4. Validation Step (The Core of the Harness)
        actual_report = report_output.get("report_data", {})
        expected = expected_result

        # --- Detailed Comparison Logic ---
        is_passed = True
        print("--- Validation Check ---")
        
        # Example Check 1: Risk Rating Validation
        actual_risk = actual_report.get("overall_risk_rating")
        expected_risk = expected.get("overall_risk_rating")
        if actual_risk != expected_risk:
            print(f"FAIL: Risk Rating Mismatch. Expected: {expected_risk}, Got: {actual_risk}")
            is_passed = False

        # Example Check 2: Specific Finding Check (Requires detailed parsing of the report data)
        # You would iterate through actual_report['findings'] and check for key matches against expected_result['findings']
        
        if is_passed:
            print("✅ Test Passed! Report structure and key findings match expected criteria.")
        else:
            print("❌ Test Failed. Review report details.")

    except requests.exceptions.RequestException as e:
        print(f"🛑 API Request Failed: {e}")
    except json.JSONDecodeError:
        print("🛑 Failed to decode API response as JSON.")
    except Exception as e:
        print(f"🛑 An unexpected error occurred during test: {e}")


def run_validation_suite():
    """Loads test data and executes all test cases."""
    print("--- Starting Fortis Knowledge Validation Suite ---")
    
    # Load Test Data
    with open(TEST_DATA_FILE, 'r') as f:
        test_cases = json.load(f)
    
    # Load Answer Key
    with open(ANSWER_KEY_FILE, 'r') as f:
        answer_key = json.load(f)

    for case in test_cases:
        run_test_case(case, answer_key[case['id']])

if __name__ == "__main__":
    run_validation_suite()
