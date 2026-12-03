# -*- coding: utf-8 -*-
"""
BSC / EVM 地址推导 黄金参考实现
助记词 -> PBKDF2 种子 -> BIP32 主密钥 -> m/44'/60'/0'/0/0 私钥
      -> secp256k1 公钥 -> Keccak-256 -> 0x 地址

课程实验用途：只算地址，不签名、不广播、不联网。
用法：
    python bsc_addr.py                 # 新生成一组12词助记词（写本地 txt），推导地址
    python bsc_addr.py --selftest      # 用 BIP39 官方测试向量自检，应输出 PASS
    python bsc_addr.py --file m.txt    # 从本地 txt 读助记词再推导（不经过聊天/网页）
"""
import os
import sys
import ecdsa
from mnemonic import Mnemonic
from bip32utils import BIP32Key
from Crypto.Hash import keccak

HARDEN = 2 ** 31          # 2147483648，BIP32 硬化偏移：索引加上它 = 该层用私钥派生（带 ' 的那几层）
COIN_ETH = 60             # SLIP-0044 给 ETH/BSC 家族的门牌号，所以 BSC 和 ETH 地址是同一个
PBKDF2_ROUNDS = 2048      # BIP39 规定助记词加盐迭代 2048 轮（库内部已写死，这里只作对照常量）
MNEMONIC_FILE = "mnemonic_test.txt"

# BIP39 官方测试助记词，以及它在 m/44'/60'/0'/0/0 下的公认地址，用来一键验链路
VECTOR_WORDS = " ".join(["abandon"] * 11 + ["about"])
VECTOR_ADDR = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"


def mask(s: str, n: int = 6) -> str:
    """打码：只露前 n 个字符，防止助记词/私钥被截图或日志留底"""
    s = str(s)
    return s[:n] + "***已隐藏***" if len(s) > n else "***已隐藏***"


def seed_from_words(words: str, passphrase: str = "") -> bytes:
    """BIP39：助记词 + 盐("mnemonic"+passphrase) -> PBKDF2-HMAC-SHA512 迭代2048轮 -> 64字节种子"""
    return Mnemonic.to_seed(words, passphrase=passphrase)


def privkey_from_seed(seed: bytes, account: int = 0, index: int = 0) -> bytes:
    """BIP44 路径 m/44'/60'/account'/0/index 派生私钥（32字节）

    注意：BIP32 主密钥必须吃 64 字节种子，不能吃 16 字节熵，
    喂错了整套派生结果就全错（这是最常见的踩坑点）。
    """
    node = BIP32Key.fromEntropy(seed)                       # m
    node = node.ChildKey(44 + HARDEN)                       # m/44'
    node = node.ChildKey(COIN_ETH + HARDEN)                 # m/44'/60'
    node = node.ChildKey(account + HARDEN)                  # m/44'/60'/0'
    node = node.ChildKey(0)                                 # m/44'/60'/0'/0   收款链
    node = node.ChildKey(index)                             # m/44'/60'/0'/0/0 第0个地址
    priv = node.PrivateKey()                              # 32字节
    n = ecdsa.SECP256k1.order                             # secp256k1 曲线阶，合法私钥必须落在 [1, n-1]
    assert 1 <= int.from_bytes(priv, "big") < n, "私钥越界，派生出的密钥非法"
    return priv


def addr_from_priv(priv: bytes) -> str:
    """私钥 -> 公钥(64字节 x||y，去掉04前缀) -> Keccak-256 -> 取末20字节 -> 0x地址"""
    sk = ecdsa.SigningKey.from_secret_exponent(int.from_bytes(priv, "big"),
                                               curve=ecdsa.SECP256k1)
    pub = sk.get_verifying_key().to_string()   # 64字节；不是65字节，说明没带 04 前缀
    k = keccak.new(digest_bits=256)            # 必须是 Keccak，不是 SHA3-256，填充规则不同
    k.update(pub)
    return "0x" + k.hexdigest()[-40:]


def to_checksum(addr_hex: str) -> str:
    """EIP-55 混合大小写校验和，钱包 App 里显示的就是这个形态，按字符逐个比对用"""
    body = addr_hex.lower().replace("0x", "")
    k = keccak.new(digest_bits=256)
    k.update(body.encode("ascii"))
    h = k.hexdigest()
    out = "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c
                  for i, c in enumerate(body))
    return "0x" + out


def load_words(argv) -> tuple:
    """取助记词：命令行给文件就读文件，否则新生成一组并落盘"""
    if "--file" in argv:
        path = argv[argv.index("--file") + 1]
        with open(path, "r", encoding="utf-8-sig") as f:
            words = " ".join(f.read().split())
    else:
        words = Mnemonic("english").generate(strength=128)   # 128位熵 -> 12个词
        with open(MNEMONIC_FILE, "w", encoding="utf-8") as f:
            f.write("# 仅测试用，别放钱；导入过任何联网设备的助记词都不能再当冷钱包\n")
            f.write("# 对照完 FoxWallet 请立刻删除本文件\n")
            f.write(words + "\n")
        print(f"[0] 助记词已写入本地 {os.path.abspath(MNEMONIC_FILE)}，控制台只显示打码版")
    mnemo = Mnemonic("english")
    assert mnemo.check(words), "助记词校验和不通过，可能抄错了词或少了词"
    return words, len(words.split())


def main(argv):
    if "--selftest" in argv:
        seed = seed_from_words(VECTOR_WORDS)
        got = addr_from_priv(privkey_from_seed(seed))
        ok = got.lower() == VECTOR_ADDR.lower()
        print("种子长度:", len(seed), "字节 | 派生地址:", got)
        print("期望地址:", VECTOR_ADDR)
        print("结果:", "PASS 链路正确" if ok else "FAIL 链路有问题，往下别继续")
        return 0 if ok else 1

    words, n = load_words(argv)
    seed = seed_from_words(words)
    priv = privkey_from_seed(seed)

    print(f"[1] 助记词(打码): {words.split()[0]} ... {words.split()[-1]}  共{n}个词")
    print(f"[2] 种子(打码)  : {mask(seed.hex())}   长度 {len(seed)} 字节")
    print(f"[3] 私钥(打码)  : {mask(priv.hex())}   长度 {len(priv)} 字节，路径 m/44'/60'/0'/0/0")
    print(f"[4] BSC地址     : {to_checksum(addr_from_priv(priv))}")
    print()
    print("同一助记词下的前3个地址（末位 0/1/2）:")
    for i in range(3):
        p = privkey_from_seed(seed, index=i)
        print(f"  地址{i}: {to_checksum(addr_from_priv(p))}")
    print()
    print(">>> 拿本地 txt 里的助记词导入 FoxWallet（EVM 默认路径），比第0个地址；")
    print(">>> 一致就通关，然后删掉 txt 和这组测试钱包。")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
