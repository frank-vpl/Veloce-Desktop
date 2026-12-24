/*
 * Compiled only by the explicit UI preview build. No endpoint here is
 * routable: the fixture below is sample data for screenshots and layout
 * work, never a real subscription.
 */
import { defaults, unpack, type Store } from "./model";
export const preview = import.meta.env.MODE === "preview";
/** Sample store used only by the UI preview build. */
export function fixture(): Store {
  const nodes = unpack(
    {
      outbounds: [
        "🇩🇪 Frankfurt 01",
        "🇳🇱 Amsterdam 02",
        "🇬🇧 London 01",
        "🇫🇷 Paris 03",
        "🇨🇦 Toronto 01",
        "🇫🇮 Helsinki 02",
        "🇸🇪 Stockholm 01",
        "🇯🇵 Tokyo 02",
      ].map((tag, i) => ({
        tag,
        server: "demo" + i + ".invalid",
        server_port: 443,
        type: ["vless", "trojan", "vmess", "hysteria2"][i % 4],
        tls: { enabled: true },
      })),
    },
    "preview",
  );
  return {
    sources: [
      {
        name: "Europe Plus",
        updated: Date.now(),
        url: "",
        id: "preview",
        nodes,
      },
    ],
    settings: { ...defaults },
    stars: [nodes[0].id, nodes[2].id, nodes[3].id],
    selected: nodes[0].id,
  };
}
