import validator from "validator"

export function isValidUrl(string: string): boolean {
  return validator.isURL(string)
}
