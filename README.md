# HD Wallet Lab — HD 钱包密钥派生参考实现

从 BIP39 助记词到 EVM（BSC/ETH）地址的完整推导链路，作为嵌入式硬件钱包实验的参考

>  助记词导入过任何联网设备后即不可再作冷钱包种子。

## 推导链路

```
助记词(12词, 128位熵)
  │  PBKDF2-HMAC-SHA512 × 2048轮, 盐 "mnemonic"+passphrase
  ▼
种子 (64 字节)
  │  HMAC-SHA512("Bitcoin seed") → BIP32 主密钥
  ▼
m / 44' / 60' / 0' / 0 / 0        ← BIP44 标准 EVM 路径
  │  secp256k1 曲线乘法
  ▼
公钥 (64 字节, x‖y, 无 04 前缀)
  │  Keccak-256 (注意: 不是 SHA3-256, 填充规则不同)
  ▼
0x + 哈希末尾 20 字节 = BSC/ETH 地址 (EIP-55 校验和格式)
```

## 快速开始

```bash
pip install mnemonic bip32utils ecdsa pycryptodome

# 自检: 使用 BIP39 官方测试向量, 预期输出 PASS
python bsc_addr.py --selftest

# 生成一组 12 词测试助记词并推导地址 (助记词只落本地 txt, 控制台打码)
python bsc_addr.py

# 从已有助记词文件推导 (路径: 助记词不经过聊天窗口/网页)
python bsc_addr.py --file mnemonic_test.txt
```

### 自检基准

`abandon`×11 + `about` 在 `m/44'/60'/0'/0/0` 下的公认地址：

```
0x9858EfFD232B4033E47d90003D41EC34EcaEda94
```

## 常见错误排查

| # | 检查点 | 方法 |
|---|---|---|
| 1 | 派生路径必须是 `44'/60'/0'/0/0` 六层 | 与钱包 App 显示的路径逐字比对 |
| 2 | 硬化偏移 `44 + 2**31 = 2147483692` | Python 里打印核对 |
| 3 | 必须用 Keccak-256 而非 SHA3-256 | `keccak256("") == c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470` |
| 4 | 公钥长度必须 64 字节 | `len(pub)`；65 字节说明带了 `04` 前缀，取 `pub[1:]` 再哈希 |
| 5 | BIP32 主密钥必须吃 64 字节种子 | 喂 16 字节熵会得到完全错误的树 |

## 路线图

- [x] 阶段一：Python 参考实现 + 钱包实测对拍（已通过 FoxWallet 验证）
- [ ] 阶段二：STM32F103C8T6 移植（mbedtls + trezor-crypto, ADC 噪声熵源, OLED 显示）
- [ ] 阶段三：离线 ECDSA 签名与签名验证对拍

## 依赖

| 包 | 用途 |
|---|---|
| mnemonic | BIP39 助记词生成 / 校验 / PBKDF2 种子 |
| bip32utils | BIP32 分层确定性派生 |
| ecdsa | secp256k1 公钥计算 |
| pycryptodome | Keccak-256（`Crypto.Hash.keccak`） |

## 安全声明

- 本项目**目前仅算出地址**，不包含转账、签名广播、链上交互功能。
- 输出对助记词/种子/私钥打码，地址可完整显示。
- 请勿将真实资产的助记词用于本项目的任何流程。

## 参考

- [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) — 助记词与种子
- [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) — 分层确定性钱包
- [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) — 多账户路径约定
- [SLIP-44](https://github.com/satoshilabs/slips/blob/master/slip-0044.md) — 链编号表（ETH/BSC = 60）
- [EIP-55](https://eips.ethereum.org/EIPS/eip-55) — 地址大小写校验和

## License

MIT
