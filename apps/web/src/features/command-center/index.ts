import { renderCommandCenterHtml } from '../../../../../packages/ui-command-center/src';
import type { CommandCenterModel } from '../../../../../packages/ui-command-center/src';

export interface CommandCenterPreviewProps {
  model: CommandCenterModel;
}

export function renderCommandCenterPreview(props: CommandCenterPreviewProps): string {
  return renderCommandCenterHtml(props.model);
}

export const commandCenterBuyerPrinciple = {
  headline: 'Every screen must explain what it proves, how to interpret it, and which export to generate next.',
  rule: 'The UI is treated as interactive diligence infrastructure, not decoration.'
};
