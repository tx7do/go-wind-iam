// 设备指纹：登录时随 device_id 上报，供后端风控做「陌生设备」判定
// （比 UserAgent 稳定——UA 会随浏览器升级漂移，见 risk.SignalSnapshot 注释）。
//
// 实现取舍：随机持久 ID（localStorage）而非浏览器特征哈希——特征哈希在
// 升级/换配置后漂移会造成误报陌生设备；随机 ID 语义即「这台浏览器实例」，
// 换浏览器/清存储=新设备，符合风控语义。Safari 私密模式等 localStorage
// 不可用时返回空串，后端回退 UA 比较。

const KEY = 'iam-device-fingerprint';

function randomHex(bytes: number): string {
  const arr = new Uint8Array(bytes);
  if (globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < bytes; i++) arr[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** 取当前设备指纹（无则生成并持久化；存储不可用返回空串） */
export function getDeviceFingerprint(): string {
  try {
    let v = localStorage.getItem(KEY);
    if (!v) {
      v = `df-${randomHex(16)}`;
      localStorage.setItem(KEY, v);
    }
    return v;
  } catch {
    return '';
  }
}
