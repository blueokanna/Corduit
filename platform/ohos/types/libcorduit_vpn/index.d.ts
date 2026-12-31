declare const engine: {
  start(fd: number, profile: string): bigint;
  stop(session: bigint): void;
};
export default engine;
