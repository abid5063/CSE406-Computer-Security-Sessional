/* Find the cache line size by running `getconf -a | grep CACHE` */
const LINESIZE = 64;

function readNlines(n) {
  /*
   * Implement this function to read n cache lines.
   * 1. Allocate a buffer of size n * LINESIZE.
   * 2. Read each cache line (read the buffer in steps of LINESIZE) 10 times.
   * 3. Collect total time taken in an array using `performance.now()`.
   * 4. Return the median of the time taken in milliseconds.
   */
  // 1. Allocate a buffer of size n * LINESIZE
  const buffer = new Uint8Array(n * LINESIZE);
  const times = [];

  for (let round = 0; round < 10; round++) {
    const start = performance.now();
    let sum = 0;
    // 2. Read each cache line (step by LINESIZE)
    for (let i = 0; i < buffer.length; i += LINESIZE) {
      sum += buffer[i]; // Access each cache line
    }
    // Prevent compiler optimization
    if (sum === -1) console.log('Impossible');
    const end = performance.now();
    times.push(end - start);
  }

  // 3. Return the median of the time taken in milliseconds
  times.sort((a, b) => a - b);
  const mid = Math.floor(times.length / 2);
  return times.length % 2 === 0 ? (times[mid - 1] + times[mid]) / 2 : times[mid];
}

self.addEventListener("message", function (e) {
  if (e.data === "start") {
    const results = {};
    // n = 1, 10, 100, ..., 10,000,000
    const ns = [];
    for (let n = 1; n <= 10000000; n *= 10) ns.push(n);
    for (const n of ns) {
      try {
        const median = readNlines(n);
        results[n] = median;
      } catch (err) {
        break; // If any value of n fails, break the loop
      }
    }
    self.postMessage(results);
  }
});
