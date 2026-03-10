/* Find the cache line size by running `getconf -a | grep CACHE` */
const LINESIZE = 64;
/* Find the L3 size by running `getconf -a | grep CACHE` */
const LLCSIZE = 6 * 1024 * 1024;
/* Collect traces for 10 seconds; you can vary this */
const TIME = 10000;
/* Collect traces every 10ms; you can vary this */
const P = 10; 

function sweep(P) {
    /*
     * Implement this function to run a sweep of the cache.
     * 1. Allocate a buffer of size LLCSIZE.
     * 2. Read each cache line (read the buffer in steps of LINESIZE).
     * 3. Count the number of times each cache line is read in a time period of P milliseconds.
     * 4. Store the count in an array of size K, where K = TIME / P.
     * 5. Return the array of counts.
     */
    // 1. Allocate a buffer of size LLCSIZE
    const buffer = new Uint8Array(LLCSIZE);
    const K = Math.floor(TIME / P);
    const counts = [];
    for (let k = 0; k < K; k++) {
        let count = 0;
        const start = performance.now();
        while (performance.now() - start < P) {
            // Sweep through the buffer, touching each cache line
            let sum = 0;
            for (let i = 0; i < buffer.length; i += LINESIZE) {
                sum += buffer[i];
            }
            // Prevent optimization
            if (sum === -1) console.log('Impossible');
            count++;
        }
        counts.push(count);
    }
    return counts;
}   

self.addEventListener('message', function(e) {
    /* Call the sweep function and return the result */
    if (e.data === 'start') {
        const result = sweep(P);
        self.postMessage(result);
    }
});