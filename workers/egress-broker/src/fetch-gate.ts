/** Bounds concurrent upstream sockets without changing approval or request budgets. */
export function createFetchGate(maxConcurrent = 6, maxWaiting = 100) {
  let active = 0;
  const waiting: Array<{ wake: () => void; reject: (error: Error) => void; timer: ReturnType<typeof setTimeout> }> = [];
  const release = () => {
    const next = waiting.shift();
    if (next) { clearTimeout(next.timer); next.wake(); }
    else active -= 1;
  };
  return async (): Promise<() => void> => {
    if (active < maxConcurrent) { active += 1; return release; }
    if (waiting.length >= maxWaiting) throw new Error("Broker upstream queue full");
    await new Promise<void>((resolve, reject) => {
      const waiter = { wake: resolve, reject, timer: setTimeout(() => {
        const index = waiting.indexOf(waiter);
        if (index >= 0) waiting.splice(index, 1);
        reject(new Error("Broker upstream queue timed out"));
      }, 45_000) };
      waiting.push(waiter);
    });
    return release;
  };
}
