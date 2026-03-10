import time
import json
import os
import signal
import sys
import random
import traceback
import socket
import requests
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from webdriver_manager.chrome import ChromeDriverManager
import database
from database import Database

WEBSITES = [
    # websites of your choice
    "https://cse.buet.ac.bd/moodle/",
    "https://google.com",
    "https://prothomalo.com",
]

TRACES_PER_SITE = 500
FINGERPRINTING_URL = "http://localhost:5000" 
OUTPUT_PATH = "dataset.json"

# Initialize the database to save trace data reliably
database.db = Database(WEBSITES)

""" Signal handler to ensure data is saved before quitting. """
def signal_handler(sig, frame):
    print("\nReceived termination signal. Exiting gracefully...")
    try:
        database.db.export_to_json(OUTPUT_PATH)
    except:
        pass
    sys.exit(0)
signal.signal(signal.SIGINT, signal_handler)


"""
Some helper functions to make your life easier.
"""

def is_server_running(host='127.0.0.1', port=5000):
    """Check if the Flask server is running."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    result = sock.connect_ex((host, port))
    sock.close()
    return result == 0

def setup_webdriver():
    """Set up the Selenium WebDriver with Chrome options."""
    chrome_options = Options()
    chrome_options.add_argument("--window-size=1920,1080")
    service = Service(ChromeDriverManager().install())
    driver = webdriver.Chrome(service=service, options=chrome_options)
    return driver

def retrieve_traces_from_backend(driver):
    """Retrieve traces from the backend API."""
    traces = driver.execute_script("""
        return fetch('/api/get_results')
            .then(response => response.ok ? response.json() : {traces: []})
            .then(data => data.traces || [])
            .catch(() => []);
    """)
    
    count = len(traces) if traces else 0
    print(f"  - Retrieved {count} traces from backend API" if count else "  - No traces found in backend storage")
    return traces or []

def clear_trace_results(driver, wait):
    """Clear all results from the backend by pressing the button."""
    clear_button = driver.find_element(By.XPATH, "//button[contains(text(), 'Clear all results')]")
    clear_button.click()

    wait.until(EC.text_to_be_present_in_element(
        (By.XPATH, "//div[@role='alert']"), "Cleared"))
    
def is_collection_complete():
    """Check if target number of traces have been collected."""
    current_counts = database.db.get_traces_collected()
    remaining_counts = {website: max(0, TRACES_PER_SITE - count) 
                      for website, count in current_counts.items()}
    return sum(remaining_counts.values()) == 0

"""
Your implementation starts here.
"""

def clear_results_api():
    try:
        requests.post(f"{FINGERPRINTING_URL}/api/clear_results")
    except Exception as e:
        print(f"Warning: Could not clear results via API: {e}")

def collect_single_trace(driver, wait, website_url, site_idx, refresh_page=False):
    """Automate trace collection for a single website visit, reusing tabs."""
    try:
        # Optionally refresh the fingerprinting page
        if refresh_page:
            driver.switch_to.window(driver.window_handles[0])
            driver.get(FINGERPRINTING_URL)
            time.sleep(2)
        # Tab 0: Fingerprinting page, Tab 1: Target website
        driver.switch_to.window(driver.window_handles[1])
        driver.get(website_url)
        time.sleep(2)
        scroll_times = random.randint(3, 7)
        for _ in range(scroll_times):
            driver.execute_script("window.scrollBy(0, window.innerHeight);")
            time.sleep(random.uniform(0.5, 1.5))
        driver.switch_to.window(driver.window_handles[0])
        time.sleep(1)
        # Try to find and click the button, with fallback reload
        for attempt in range(2):
            try:
                collect_btn = wait.until(EC.element_to_be_clickable((By.XPATH, "//button[contains(translate(normalize-space(text()), 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'), 'COLLECT TRACE')]")))
                collect_btn.click()
                break
            except Exception as e:
                if attempt == 0:
                    print("Button not clickable, reloading fingerprinting page and retrying...")
                    driver.get(FINGERPRINTING_URL)
                    time.sleep(2)
                else:
                    print("Could not find 'Collect Trace' button after reload. Available buttons on page:")
                    buttons = driver.find_elements(By.TAG_NAME, "button")
                    for btn in buttons:
                        print(f"- '{btn.text}'")
                    raise e
        prev_traces = retrieve_traces_from_backend(driver)
        prev_count = len(prev_traces)
        for _ in range(20):
            time.sleep(0.5)
            traces = retrieve_traces_from_backend(driver)
            if len(traces) > prev_count:
                database.db.save_trace(website_url, site_idx, traces[-1])
                print(f"Trace collected for {website_url}")
                count = database.db.get_traces_collected().get(website_url, 0)
                print(f"Total traces collected for {website_url}: {count}")
                clear_results_api()
                return True
        print(f"No new trace collected for {website_url} after clicking button.")
        return False
    except Exception as e:
        print(f"Error collecting trace for {website_url}: {e}")
        traceback.print_exc()
        return False


def collect_fingerprints(driver, target_counts=None):
    """Main logic to collect fingerprints for all websites, reusing tabs."""
    wait = WebDriverWait(driver, 20)
    total_collected = 0
    if target_counts is None:
        target_counts = {w: TRACES_PER_SITE for w in WEBSITES}
    driver.get(FINGERPRINTING_URL)
    time.sleep(2)
    if len(driver.window_handles) < 2:
        driver.execute_script("window.open('');")
    for website in WEBSITES:
        current_count = database.db.get_traces_collected().get(website, 0)
        to_collect = target_counts[website] - current_count
        print(f"Collecting {to_collect} traces for {website}...")
        for i in range(current_count, current_count + to_collect):
            refresh_page = (i % 10 == 0 and i != current_count)
            try:
                success = collect_single_trace(driver, wait, website, i, refresh_page=refresh_page)
                if not success:
                    print(f"Failed to collect trace {i+1} for {website}. Retrying...")
                    time.sleep(2)
                    continue
                total_collected += 1
                time.sleep(random.uniform(1, 2))
            except Exception as e:
                print(f"WebDriver error: {e}. Restarting browser...")
                driver.quit()
                driver = setup_webdriver()
                driver.get(FINGERPRINTING_URL)
                time.sleep(2)
                if len(driver.window_handles) < 2:
                    driver.execute_script("window.open('');")
                wait = WebDriverWait(driver, 20)
    return total_collected


def main():
    """Start the automated data collection process."""
    try:
        # 1. Check if Flask server is running
        if not is_server_running():
            print("Flask server is not running at http://localhost:5000. Please start it first.")
            return
        # 2. Initialize the database
        database.db.init_database()
        # 3. Set up Selenium WebDriver
        driver = setup_webdriver()
        try:
            # 4. Start collection process
            while not is_collection_complete():
                collected = collect_fingerprints(driver)
                print(f"Collected {collected} new traces in this run.")
                if is_collection_complete():
                    print("Collection complete!")
                    break
                else:
                    print("Collection incomplete, retrying...")
            # 5. Export collected data to JSON
            database.db.export_to_json(OUTPUT_PATH)
        finally:
            driver.quit()
    except Exception as e:
        print(f"Fatal error: {e}")
        traceback.print_exc()
        try:
            database.db.export_to_json(OUTPUT_PATH)
        except:
            pass
        sys.exit(1)

if __name__ == "__main__":
    main()
