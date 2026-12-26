"""Check the pinned response filter references as data, without running JavaScript."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen


RULES = "app2smile/rules"
SCRIPTS = "ddgksf2013/Scripts"
SOURCES = {
    "adsense-rules": (RULES, "5cf932685a5a73fe2df0ef96f4aa67c9ff1ce288",
                      "171f97bb25c6cb29aeb134acdddca5c96b06e0e70a6e4f670914eba1c8f3b662"),
    "qidian-rules": (RULES, "e5c2707ba66005405c0c55611360ab02b64b7879",
                     "e599a063040ecb222ad5d4f8666157ef1ee31495aef6d87fb13453dce46f5c19"),
    "qq-news-rules": (RULES, "9b7c03e1cf08401da24f7eed33699e68a46d30d3",
                      "98b921f278eae3f4d99751a35c2b0c867b9716bd20713da14859f4033f8c7394"),
    "tieba-json-rules": (RULES, "cbdd1c7b1e5307124e7b3672eac0fd27964bd900",
                         "91040c0d5bf906357829d8df344a3bdce00b59e6c24f255e54a2ef7a46d04c69"),
    "tieba-proto-rules": (RULES, "80dbf06aee7ef27882359151a0f9272fa8c94601",
                          "6015d737870b6d89c38a0181479ed715e07d11b5a2c3746f96f95e25835e8610"),
    "weread": ("Maasea/sgmodule", "30dd48682172a28f665b27aa093e8383d3eb6d1c",
               "6431690b99d3063532c50c7777af1fa47fd1e00e5262c45c63a371864dee9189"),
    "amdc": (SCRIPTS, "caa80cafec68d2a90dd8326373ac7c7aa45ce55c",
             "8217f2150f8d12ae04d2c49b5da0a838e83f4de68b34df71c2da16cc1267898f"),
    "qx-amap": (SCRIPTS, "578533ad02749c09431997fc3ab70421d51953da",
                "936aaaf97cf69b8a5a25ba49303c0470a16ac48851e8bf58080ff9f129ff7c48"),
    # Earlier readable edition used to check the response field names.
    "qx-amap-34fa2b41e3f": (SCRIPTS, "ff594b80a207b17ae582d00c36cef68f8c2aa1a5",
                            "6c934592dec5527956666a52e31ede5c70f5b952a5de339ac4f4da514a8119f9"),
    "qx-caixinads": (SCRIPTS, "771d6755e331806a71fe81351715b38862d7ceb1",
                     "592c181611f5b89682c93cfc59a29de84e35606e8ab1837118a175886acd6e58"),
    "qx-12306": (SCRIPTS, "dda9e3287637b43a713b4f6c6471fa036eece8b8",
                 "4723bc2236835eea0a8b79529c832a9af1cfd37fa1b160becb3a4b51f9067cd5"),
    "qx-wechat-redirect": ("zZPiglet/Task", "e6c61c12a12446f553d1bbc062b1d189c639f98e",
                           "79098ac4d2eb7932c9b2b45ac7891469703626855e5d13ab4374af52cc48983e"),
    "qx-weixin110": (SCRIPTS, "a141cea9da06ce2f54c038f0fb25093ef6b85824",
                     "46067f2f84b38afedc9115b881f1d06018feb76a17b949a596fb261abae36a7b"),
    "qx-wechat-nobyda": ("NobyDa/Script", "4300424b4488069ae09f81545c91ab89ec8d830d",
                         "f661257b7bdedf5de63c6a9272f4e646829d8b95607f60faecd9ced39afa2c24"),
    "qx-people-news": ("irenemsIrenes/profiles", "4e0b9357db2d1c8ae7eea0d9e227714ca08ea44b",
                       "f90d6b9dfb8d741aaf94ce07048d985fd458ffdeccb7d3f6e113b55c4f6bbf66"),
    "qx-weibo-main": ("zmqcherish/proxy-script", "79ba9f22b12f7ce75f05316d9d49d52b2b2d0a15",
                      "8c9fd6cf844ce25fedcd71591c090c614a5e8aed7429f8f38e31b24e46b5a887"),
    "qx-weibo-launch": ("zmqcherish/proxy-script", "63785a7270bdcb77922b5613e6885ed240f7044a",
                        "1ebea73aa974503abf72371cd32bdda86975dbad9beaf4c6f648db6debb75fa6"),
    "qx-coolapk": (SCRIPTS, "0bd9c31cde260bb53947e3c3eb1151183067c398",
                   "79b28bcbeb4b7b150a21ed20d7d50d9cee2bb91ff5110e9f34dc3be54b0991e4"),
    "qx-coolapk-4f99b71016b": (SCRIPTS, "6b3a98af77098bee583cf52475c44ac0cdd864c0",
                               "ede042fa81090935011dd77821343bda39f92e7c67cb9f6dbe67e6de1565d574"),
    # Last version at this path before it was renamed to redbook_json.js.
    "qx-xiaohongshu": (SCRIPTS, "1b412dbb550f4321a967731cc397a70955a5f0d3",
                       "39ee7fc1707f02993f9bf1084aeaa237b34c3dfd5c38f25dead04e8c33e557ed"),
    "qx-fly": (SCRIPTS, "e78d3fb62705e1f550eedcbfc0fc0996bd0930f9",
               "83a8f1d03b3b5fa903b9d31102f12bce0eadd238eac5325f1e1ee032c090cdeb"),
    "qx-jd_json": (SCRIPTS, "f0d60bb0bdacb3c62e198ed61f9b64fe5a75f039",
                   "07973f97d8ae97beac1b106e858e9ebfdbc973127d7badd73912cf9ec41ddd55"),
    "qx-shunfeng_json": (SCRIPTS, "e631582ef1258d9a6ac4b0b4b712088477d533af",
                         "63d75bd700e36799dfa1b2fd0111e5ed26c27e9db910b096e902ae62d017cb56"),
    "qx-startup": (SCRIPTS, "e45af94f8f5adc2e4cdf7f41341d1ab38b9afc3e",
                   "94c0f1d3a0e6c9e0188a78d9cc937c8fdcf7c06ce87a3225ae37c3a3468f21aa"),
    "qx-stay": (SCRIPTS, "e73764c1c003124c557ab6760d60413fa9675a10",
                "7f4a7b8170640d7479f0e0d9124dc29ee8764e5260ff39d1b67394c16294a147"),
    "qx-weibo_json": (SCRIPTS, "2e2fcb24a34b6b60ea9b23c1af049947660e0061",
                      "1714a128eb1e2cc5c333e93bd66c860cbaa6a76bae0a3c9d15d5138fcd30b151"),
    "qx-weibo_search_info": (SCRIPTS, "f16459933d8be9ab3182c74849a262017fe320b0",
                             "5404166f304ace3d4749e18500d595acadaf5c913d13c5b196657a05149872ac"),
    "qx-weibo_search_topic": (SCRIPTS, "c1663dfdbee9157ea29fbb7886330532c0d65eaf",
                              "57881f577f253467924a5ce8698997bdc1dfaa102ca93c2538065d44a564215d"),
    "qx-bing": (SCRIPTS, "60f92ea7c9e2bdf58254e4132beadc125bc3241c",
                "12ecdd295de9c427dbd0fbed9d356d70e6b5c0afe0105fb7f678484b4fc98ce5"),
    "qx-bilibili_cc": (SCRIPTS, "4705b5fff77542ce2d488a74940ece51c4b98df8",
                       "ebe4b45dd406d3355b9b3ca9e291994c135fd32e69209e2d494f4942a2885a58"),
    "qx-applet": (SCRIPTS, "cb93df29c8de78ed49e65356f0449c3c2802d0e2",
                  "0e2ffdd010b7f1ee38c526af5b7842f8fe3af89bf7ccd298596025baa4471855"),
    "qx-zhangshanggongjiao": (SCRIPTS, "4c3dcd72770afb030eeb24ee1ddb7fc19d5af05d",
                              "0a2ebfbf41ed4b7dbd39f4aa50616ac42cd59d5eb0baa026fc1b98e7a4f5a8bb"),
    "qx-cainiao_json": (SCRIPTS, "f05de73804fd3f6b52d473ba83c19c322a6d02b3",
                        "508701b04e3289d37d9baa649dce8a317329b21ebd4433872dc7906866bcdd5c"),
    "qx-keepStyle": (SCRIPTS, "1f6b693f15334b5bee935507454b61f3f17909a4",
                     "199783afcdd891bfd5fa298638e5806263521c14fd561ab6fda84efe5fe1e332"),
    "qx-caiyun_json": (SCRIPTS, "e81944020195ff7956598255fe7bfa425d9cbeb1",
                       "1a165112aac24bf3830fa47b77d223d85beffdeaf91ee96eef05ab9429b36844"),
    "qx-chelaile": (SCRIPTS, "19310afbb13ac1877762ae6b2355fc1c48bb3673",
                    "5ac31e6d28f37526c61efac734e34211a55e4afde5f5bb8bea94eaa543c04e95"),
    "qx-douban": (SCRIPTS, "1b4e988aec077c64c7385daf54604796bfaf5551",
                  "ee2de7bbbf4cd8aee45956f8ddda2945db8fd5d7377934be9497c6138ed5d583"),
    "qx-zhihu": ("id77/QuantumultX", "a58dfa76496d7012626eebe8a5d7f68d9c2b4902",
                 "eb82defb69cbf2b0b733bd03a50892d040263311c2f8aeee478e9e35a9f067ab"),
    "qx-reddit": (SCRIPTS, "bea5a31d9838ee08ffd5bbc24fe00ace406e1682",
                  "9fba62bb23f38607739e135376c88c8276d4f26d7e1cac478ad7467cedd0590e"),
    "qx-smzdm_json": (SCRIPTS, "099df9fa64a40fdd830cdd2288d3c8d7bb808b4a",
                      "cbcabf770447117a66358314950a4233448eeb86274ccfb96d148294d327eece"),
    "qx-ximalaya_json": (SCRIPTS, "2e5b74ccbe5b0fd783f873c392d7f2393758ca57",
                         "2b0cb0abf3cf9eaf16e45591c947d2ab1905c2fa5aa8c1ca56ac1f3b4cf19533"),
}


def fetch(repo, blob):
    url = f"https://api.github.com/repos/{repo}/git/blobs/{blob}"
    request = Request(url, headers={"Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=30) as response:
        entry = json.loads(response.read(256 << 10))
    if entry.get("sha") != blob or entry.get("encoding") != "base64":
        raise ValueError(f"Unexpected response for {repo} blob {blob}")
    return base64.b64decode(entry["content"].replace("\n", ""), validate=True)


def subtitle_pairs(data):
    """Derive the first-match mapping from the two literal character lists."""
    text = data.decode("utf-8")
    simple, traditional = [re.findall(r"function char" + suffix + r"\(\)\s*\{\s*return '([^']+)'", text)[0]
                           for suffix in ("jt", "ft")]
    chars = {}
    for original, target in zip(traditional, simple, strict=True):
        chars.setdefault(original, target)
    changes = {k: v for k, v in chars.items() if k != v}
    if [changes.pop(c) for c in "「」『』"] != ['"', '"', '‘', '’']:
        raise ValueError("Unexpected subtitle punctuation")
    if len(changes) != 2591 or any(not '\u4e00' <= c <= '\u9fff' for pair in changes.items() for c in pair):
        raise ValueError("Unexpected subtitle character map")
    pairs = ''.join(k + changes[k] for k in sorted(changes))
    return ''.join(pairs[i:i+64] + '\n' for i in range(0, len(pairs), 64))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=Path("target"))
    parser.add_argument("--fetch", action="store_true", help="retrieve missing Git blobs from GitHub")
    parser.add_argument("--write-subtitle-pairs", action="store_true", help="regenerate the bundled CC character map")
    args = parser.parse_args()
    pending = {}
    for name, (repo, blob, digest) in SOURCES.items():
        path = args.directory / f"reference-{name}.txt"
        if path.exists():
            with path.open("rb") as source:
                data = source.read(256 << 10)
        elif args.fetch:
            data = pending[path] = fetch(repo, blob)
        else:
            parser.error(f"Missing {path}. Supply the reference or use --fetch.")
        if hashlib.sha256(data).hexdigest() != digest:
            parser.error(f"SHA-256 mismatch for {path}")
        if hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest() != blob:
            parser.error(f"Git blob mismatch for {path}")
        if name == "qx-bilibili_cc":
            pairs = subtitle_pairs(data)
            table = Path(__file__).resolve().parent / "response-filter/src/qx/subtitle-pairs.txt"
            if args.write_subtitle_pairs:
                table.write_text(pairs, encoding="utf-8", newline="\n")
            if table.read_text(encoding="utf-8") != pairs:
                parser.error("CC character map differs from the pinned reference")
        print(name, len(data), blob)
    if pending:
        args.directory.mkdir(exist_ok=True, parents=True)
        for path, data in pending.items():
            with path.open("xb") as output:
                output.write(data)


if __name__ == "__main__":
    main()
