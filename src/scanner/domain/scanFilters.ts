export type ScanHostFilters = {
  include: {
    asn: string[];
    httpStatus: number[];
    ports: number[];
    webTechStack: string[];
  };
  exclude: {
    asn: string[];
    httpStatus: number[];
    ports: number[];
    webTechStack: string[];
  };
};

export const EMPTY_SCAN_HOST_FILTERS: ScanHostFilters = {
  include: { asn: [], httpStatus: [], ports: [], webTechStack: [] },
  exclude: { asn: [], httpStatus: [], ports: [], webTechStack: [] },
};

type ParsedFilters = { filters: ScanHostFilters; error: null } | { filters: null; error: string };
type ParsedNumbers = { values: number[]; error: null } | { values: null; error: string };

function readValues(params: URLSearchParams, key: string): string[] {
  return params
    .getAll(key)
    .flatMap((value): string[] => value.split(","))
    .map((value): string => value.trim())
    .filter((value): boolean => value.length > 0);
}

function parseNumberValues(
  values: string[],
  min: number,
  max: number,
  label: string,
): ParsedNumbers {
  const parsed = values.map(Number);
  if (
    parsed.length > 50 ||
    parsed.some((value): boolean => !Number.isSafeInteger(value) || value < min || value > max)
  ) {
    return {
      values: null,
      error: `${label} debe contener hasta 50 enteros entre ${min} y ${max}.`,
    };
  }
  return { values: [...new Set(parsed)], error: null };
}

export function parseScanHostFilters(params: URLSearchParams): ParsedFilters {
  const filters: ScanHostFilters = {
    include: { asn: [], httpStatus: [], ports: [], webTechStack: [] },
    exclude: { asn: [], httpStatus: [], ports: [], webTechStack: [] },
  };

  for (const mode of ["include", "exclude"] as const) {
    const asnValues = readValues(params, `${mode}.asn`).map((value): string => value.toUpperCase());
    if (asnValues.length > 50 || asnValues.some((value): boolean => !/^AS\d+$/.test(value))) {
      return {
        filters: null,
        error: `${mode}.asn debe contener hasta 50 valores con formato AS123.`,
      };
    }
    filters[mode].asn = [...new Set(asnValues)];

    const statusResult = parseNumberValues(
      readValues(params, `${mode}.httpStatus`),
      0,
      599,
      `${mode}.httpStatus`,
    );
    if (statusResult.values === null) return { filters: null, error: statusResult.error };
    filters[mode].httpStatus = statusResult.values;

    const portResult = parseNumberValues(
      readValues(params, `${mode}.ports`),
      1,
      65535,
      `${mode}.ports`,
    );
    if (portResult.values === null) return { filters: null, error: portResult.error };
    filters[mode].ports = portResult.values;

    const techValues = readValues(params, `${mode}.webTechStack`);
    if (techValues.length > 50 || techValues.some((value): boolean => value.length > 120)) {
      return {
        filters: null,
        error: `${mode}.webTechStack must contain from 50 to 120 characters.`,
      };
    }
    filters[mode].webTechStack = [
      ...new Set(techValues.map((value): string => value.toLowerCase())),
    ];
  }

  return { filters, error: null };
}
