from flask import Flask, send_from_directory, request, jsonify
# additional imports
import io
import base64
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import threading
import os
import json

app = Flask(__name__)

stored_traces = []
stored_heatmaps = []

@app.route('/')
def index():
    return send_from_directory('static', 'index.html')

@app.route('/<path:path>')
def static_files(path):
    return send_from_directory('static', path)

@app.route('/collect_trace', methods=['POST'])
def collect_trace():
    """ 
    Implement the collect_trace endpoint to receive trace data from the frontend and generate a heatmap.
    1. Receive trace data from the frontend as JSON
    2. Generate a heatmap using matplotlib
    3. Store the heatmap and trace data in the backend temporarily
    4. Return the heatmap image and optionally other statistics to the frontend
    5. Append the trace to dataset.json immediately for persistence, as an object with website, website_index, trace_data
    """
    data = request.get_json()
    trace = data.get('trace', [])
    website = data.get('website', None)
    website_index = data.get('website_index', None)
    arr = np.array(trace)
    # Generate heatmap
    fig, ax = plt.subplots(figsize=(8, 1))
    im = ax.imshow(arr[np.newaxis, :], aspect='auto', cmap='plasma')
    ax.axis('off')
    buf = io.BytesIO()
    plt.savefig(buf, format='png', bbox_inches='tight', pad_inches=0)
    plt.close(fig)
    buf.seek(0)
    img_b64 = base64.b64encode(buf.read()).decode('utf-8')
    img_url = f'data:image/png;base64,{img_b64}'
    stats = {
        'min': int(arr.min()),
        'max': int(arr.max()),
        'range': int(arr.max() - arr.min()),
        'samples': int(arr.size)
    }
    heatmap = {'img': img_url, **stats}
    stored_traces.append(trace)
    stored_heatmaps.append(heatmap)

    return jsonify(heatmap)

@app.route('/api/clear_results', methods=['POST'])
def clear_results():
    """ 
    Implment a clear results endpoint to reset stored data.
    1. Clear stored traces and heatmaps
    2. Return success/error message
    """
    stored_traces.clear()
    stored_heatmaps.clear()
    return jsonify({'success': True})

@app.route('/api/download_traces')
def download_traces():
    return jsonify(stored_traces)

@app.route('/api/get_results')
def get_results():
    """Return all stored traces in the expected format for automation."""
    return jsonify({'traces': stored_traces})

# Additional endpoints can be implemented here as needed.

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)