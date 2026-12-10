import { displayName } from './remoteTree';

/**
 * Text from the server (a question at login) to show in a window: split into rows, with control
 * characters and text direction characters in visible notation (`displayName`), without empty rows.
 * So the server cannot hide part of the question or reverse its text.
 */
export function serverLines(text: string): string[] {
  return text
    .split(/\r\n|\r|\n/)
    .map((line) => displayName(line).trim())
    .filter((line) => line !== '');
}

/** Label of a field of the server's question in one row; an empty one gives `fallback`. */
export function fieldLabel(prompt: string, fallback: string): string {
  return serverLines(prompt).join(' ') || fallback;
}
