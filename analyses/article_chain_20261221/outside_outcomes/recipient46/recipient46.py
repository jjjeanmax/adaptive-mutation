"""Сверка получателя одной исторической операции AIXBT. Только чтение."""

import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path


SNAPSHOT = Path(__file__).with_name("aggregates.json")
HEIGHT, INDEX = 27_736_894, 165
TX = "0xddf07a87ec863b45fc91ea519acc7b6c318a6fdd49968d9a17aba8a0e135ee2a"
BLOCK = "0x9dbbb6b066e7366b5a5ef614484ddacf90392759535e5e802d8a5f73aff07427"
PAIR = "6443768790b15ec76f95fd699805f5f9e2a3d0c05993062b947d1b43657c899d"
AMOUNT = 55_500_000_000_000_000_000
TRACE = "https://base.drpc.org"
ARCHIVES = ("https://base.gateway.tenderly.co", "https://base-public.nodies.app")


def require(condition, label):
    if not condition:
        raise ValueError(label)


def verify(data):
    require(data["block_size"] > INDEX and data["status"] == 1, "позиция или статус")
    require(data["outer_value"] == 0 and data["frames"] == 118, "внешний вызов")
    require(data["positive_calls"] == 2 and data["recipient_calls"] == 1, "привязка")
    require(data["state_accounts"] == 6 and data["matching_increases"] == 1, "получатель")
    require(data["amount"] == data["tx_credit"] == data["block_credit"] == AMOUNT,
            "прирост получателя")
    require(data["second_amount"] > 0 and
            data["tx_debit"] == data["block_debit"] == AMOUNT + data["second_amount"],
            "списание источника")
    moment = datetime.fromisoformat(data["block_time"])
    reported = datetime.fromisoformat("2025-03-18T02:00:00+00:00")
    return {"recipient_increase_wei": data["tx_credit"],
            "source_excess_wei": data["tx_debit"] - data["tx_credit"],
            "block_minus_reported_s": int((moment - reported).total_seconds())}


def rpc(endpoint, method, *params):
    import time
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen

    allowed = ("eth_chainId", "eth_getBlockByNumber", "eth_getTransactionReceipt", "eth_getBalance")
    require((endpoint in ARCHIVES and method in allowed) or
            (endpoint == TRACE and method == "debug_traceTransaction" and params[0] == TX),
            "только чтение опубликованной операции")
    body = json.dumps(dict(id=1, jsonrpc="2.0", method=method, params=params)).encode()
    request = Request(endpoint, data=body, headers={"Content-Type": "application/json",
                                                    "User-Agent": "Lab02ReadOnlyReceiptResearch/1.0"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=25) as response:
                packet = json.loads(response.read(4_000_000))
            require(packet.get("id") == 1 and packet.get("result") is not None, "нет ответа")
            return packet["result"]
        except HTTPError as exc:
            if attempt == 2 or exc.code not in (408, 502, 503, 504):
                raise
            time.sleep(2 ** attempt)


def trace():
    root = rpc(TRACE, "debug_traceTransaction", TX, {"tracer": "callTracer"})
    frames = [root]
    for frame in frames:
        require(not frame.get("error"), "ошибка внутреннего исполнения")
        frames.extend(frame.get("calls", []))
    flows = [f for f in frames if f["type"] == "CALL" and int(f["value"], 16) > 0]
    require(len(flows) == 2, "состав движения")
    primary, other = sorted(flows, key=lambda f: int(f["value"], 16), reverse=True)
    sender, recipient = primary["from"], primary["to"]
    require(other["from"] == sender and len({sender, recipient, other["to"]}) == 3,
            "стороны движения")
    pair = bytes.fromhex(sender[2:] + recipient[2:])
    require(hashlib.sha256(pair).hexdigest() == PAIR, "публичная пара не совпадает")
    diff = rpc(TRACE, "debug_traceTransaction", TX, {
        "tracer": "prestateTracer",
        "tracerConfig": {"diffMode": True, "disableCode": True, "disableStorage": True},
    })
    balances = [{key: int(account["balance"], 16) for key, account in diff[side].items()
                 if "balance" in account} for side in ("pre", "post")]
    before, after = balances
    require(before.keys() == after.keys(), "неполные балансы до и после")
    changes = {key: after[key] - before[key] for key in before}
    return sender, recipient, {
        "frames": len(frames), "positive_calls": len(flows), "outer_value": int(root["value"], 16),
        "recipient_calls": sum(f.get("to") == recipient for f in frames),
        "amount": int(primary["value"], 16), "second_amount": int(other["value"], 16),
        "state_accounts": len(changes), "matching_increases": list(changes.values()).count(AMOUNT),
        "tx_credit": changes[recipient], "tx_debit": -changes[sender],
    }


def state(endpoint, sender, recipient):
    from datetime import timezone

    require(int(rpc(endpoint, "eth_chainId"), 16) == 8453, "сеть")
    prev, block = [rpc(endpoint, "eth_getBlockByNumber", hex(h), False)
                   for h in (HEIGHT - 1, HEIGHT)]
    receipt = rpc(endpoint, "eth_getTransactionReceipt", TX)
    require(prev["hash"] == block["parentHash"] and int(prev["number"], 16) == HEIGHT - 1
            and int(block["number"], 16) == int(receipt["blockNumber"], 16) == HEIGHT
            and receipt["blockHash"] == block["hash"] == BLOCK
            and int(receipt["transactionIndex"], 16) == INDEX
            and receipt["transactionHash"] == block["transactions"][INDEX] == TX,
            "позиция и квитанция")

    def delta(account):
        a, b = [int(rpc(endpoint, "eth_getBalance", account, hex(h)), 16)
                for h in (HEIGHT - 1, HEIGHT)]
        return b - a

    moment = datetime.fromtimestamp(int(block["timestamp"], 16), timezone.utc)
    return {"block_time": moment.isoformat(), "block_size": len(block["transactions"]),
            "status": int(receipt["status"], 16), "block_credit": delta(recipient),
            "block_debit": -delta(sender)}


def live():
    sender, recipient, data = trace()
    first, second = [state(endpoint, sender, recipient) for endpoint in ARCHIVES]
    require(first == second, "несовпадение архивов")
    return first | data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    saved = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if parser.parse_args().live:
        require(live() == saved, "изменение агрегатов")
    print(json.dumps(verify(saved), indent=2))
