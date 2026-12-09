import { buyerOnboardingFlow } from './buyer';
import { cisoOnboardingFlow } from './ciso';
import { legalOnboardingFlow } from './legal';
import { platformOnboardingFlow } from './platform';

export const onboardingFlows = [cisoOnboardingFlow, platformOnboardingFlow, legalOnboardingFlow, buyerOnboardingFlow] as const;

export function getOnboardingFlow(persona: string) {
  return onboardingFlows.find((flow) => flow.persona === persona) ?? buyerOnboardingFlow;
}

export function getOnboardingRoutes() {
  return onboardingFlows.map((flow) => ({ persona: flow.persona, label: flow.label, route: flow.route }));
}

export function isBuyerModeHiddenField(field: string) {
  return onboardingFlows.some((flow) => flow.hiddenInBuyerMode.includes(field as never));
}
