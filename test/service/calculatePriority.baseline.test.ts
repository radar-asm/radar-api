
import { describe, test, expect } from "bun:test";
import { SENSORS } from "../../src/const";
import { organizations } from './calculatePriority.test';
import { buildRiskContext } from '../../src/scanner/domain/heuristics/buildRiskContext';
import { calculatePriority, calculateRiskTotal } from '../../src/scanner/domain/heuristics/calculatePriority';

const priorityName = (priority: number) => {
  switch (priority) {
    case SENSORS.PRIORITY.LOW:
      return "LOW";
    case SENSORS.PRIORITY.MEDIUM:
      return "MEDIUM";
    case SENSORS.PRIORITY.HIGH:
      return "HIGH";
    case SENSORS.PRIORITY.CRITICAL:
      return "CRITICAL";
    default:
      return "UNKNOWN";
  }
};

describe("Organization contextual baseline", () => {
  for (const organization of organizations) {
    test(organization.name, () => {
      console.log(`\n========== ${organization.name} ==========`);

      const results = organization.assets.map((asset) => {
        const context = buildRiskContext(asset);

        const temperature = calculateRiskTotal(context);
        const priority = calculatePriority(asset);

        const result = {
          host: asset.host,

          breakdown: {
            network: context.exposure.categories.data.length > 0
              ? 40
              : context.exposure.categories.remote.length > 0
                ? 22
                : context.exposure.categories.devops.length > 0
                  ? 15
                  : context.exposure.categories.internal.length > 0
                    ? 8
                    : context.exposure.ports.length > 0
                      ? 10
                      : 0,

            impact: context.impact.matchedKeywords.map(
              (item) => item.keyword,
            ),

            ports: context.exposure.ports,

            temperature,
            priority: priorityName(priority),
          },
        };

        console.log(result);

        return {
          temperature,
          priority,
        };
      });

      const distribution = {
        totalAssets: results.length,

        LOW: results.filter(
          (r) => r.priority === SENSORS.PRIORITY.LOW,
        ).length,

        MEDIUM: results.filter(
          (r) => r.priority === SENSORS.PRIORITY.MEDIUM,
        ).length,

        HIGH: results.filter(
          (r) => r.priority === SENSORS.PRIORITY.HIGH,
        ).length,

        CRITICAL: results.filter(
          (r) => r.priority === SENSORS.PRIORITY.CRITICAL,
        ).length,

        averageTemperature:
          results.reduce((sum, r) => sum + r.temperature, 0) /
          results.length,
      };

      console.log("Organization distribution:", distribution);

      expect(results).toHaveLength(organization.assets.length);
    });
  }
});
