import { vpnExtension, VpnExtensionAbility } from '@kit.NetworkKit';
import { fileIo } from '@kit.CoreFileKit';
import { Want } from '@kit.AbilityKit';
import engine from 'libcorduit_vpn.so';

// The containing application stores the selected UTF-8 profile in its private
// files directory before requesting VPN authorization. Never trust a Want to
// supply a profile, an outbound exemption, or an arbitrary filesystem path.
export default class CorduitVpnExtension extends VpnExtensionAbility {
  private connection?: vpnExtension.VpnConnection;
  private session: bigint = 0n;

  onCreate(_want: Want): void {
    if (this.connection) {
      return;
    }
    const connection = vpnExtension.createVpnConnection(this.context);
    this.connection = connection;
    this.connect(connection).catch(() => {
      if (this.connection === connection) {
        this.disconnect();
        const info = this.context.extensionAbilityInfo;
        const own: Want = { bundleName: info.bundleName, abilityName: info.name };
        vpnExtension.stopVpnExtensionAbility(own).catch(() => console.error('Cannot terminate VPN extension'));
      }
    });
  }

  private async connect(connection: vpnExtension.VpnConnection): Promise<void> {
    const file = `${this.context.filesDir}/corduit.yaml`;
    const stat = await fileIo.stat(file);
    if (!stat.isFile() || stat.size < 1 || stat.size > 16 * 1024 * 1024) {
      throw new Error('Invalid Corduit profile');
    }
    const profile = await fileIo.readText(file, { length: stat.size });
    if (this.connection !== connection) {
      return;
    }
    const config: vpnExtension.VpnConfig = {
      addresses: [
        { address: { address: '198.18.0.1', family: 1 }, prefixLength: 16 },
        { address: { address: 'fd00:198:18::1', family: 2 }, prefixLength: 64 }
      ],
      routes: [
        { interface: '', destination: { address: { address: '0.0.0.0', family: 1 }, prefixLength: 0 },
          gateway: { address: '0.0.0.0', family: 1 }, hasGateway: false, isDefaultRoute: true },
        { interface: '', destination: { address: { address: '::', family: 2 }, prefixLength: 0 },
          gateway: { address: '::', family: 2 }, hasGateway: false, isDefaultRoute: true }
      ],
      dnsAddresses: ['198.18.0.2'],
      isIPv4Accepted: true,
      isIPv6Accepted: true,
      mtu: 1400
    };
    const fd = await connection.create(config);
    if (this.connection !== connection) {
      await connection.destroy();
      return;
    }
    this.created = true;
    await connection.protectProcessNet();
    if (this.connection !== connection) {
      return;
    }
    this.session = engine.start(fd, profile);
  }

  private created: boolean = false;

  private disconnect(): void {
    const connection = this.connection;
    if (!connection) {
      return;
    }
    if (this.session !== 0n) {
      try {
        engine.stop(this.session);
      } catch {
        console.error('Cannot stop Corduit engine, retrying before releasing the VPN descriptor');
        setTimeout(() => {
          if (this.connection === connection) {
            this.disconnect();
          }
        }, 250);
        return;
      }
      this.session = 0n;
    }
    this.connection = undefined;
    if (this.created) {
      this.created = false;
      connection.destroy().catch(() => console.error('Cannot destroy HarmonyOS VPN'));
    }
  }

  onDestroy(): void {
    this.disconnect();
  }
}
