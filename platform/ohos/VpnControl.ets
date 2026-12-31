import { vpnExtension } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';

// Invoke from the containing UIAbility in response to the user's VPN action.
// Keep the private profile and session token out of cross-process Want extras.
export async function setCorduitVpn(bundleName: string, enabled: boolean): Promise<void> {
  const target: Want = { bundleName: bundleName, abilityName: 'CorduitVpnExtension' };
  if (enabled) {
    await vpnExtension.startVpnExtensionAbility(target);
  } else {
    await vpnExtension.stopVpnExtensionAbility(target);
  }
}
