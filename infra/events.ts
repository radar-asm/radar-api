import { EventEmitter } from "node:events";
export const apiEvents = new EventEmitter();
export const openConnections = new Set<ReadableStreamDefaultController>();