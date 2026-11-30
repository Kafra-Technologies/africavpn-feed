import base64

HEADER = ("*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,"
          "Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n")


def row(host="219.100.37.5", port=443, proto="tcp", cc="JP", score=2500000,
        speed=264000000, operator="op", message=""):
    conf = f"dev tun\nproto {proto}\nremote {host} {port}\ncipher AES-128-CBC\n"
    b64 = base64.b64encode(conf.encode()).decode()
    return f"vpn1,{host},{score},12,{speed},Japan,{cc},64,1000,5000,999,2weeks,{operator},{message},{b64}"


def csv(*rows):
    return HEADER + "\n".join(rows) + "\n*\n"
