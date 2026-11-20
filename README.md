# OpenStack Network Topology Inspector & Path Tracer (`os-topo`)

Công cụ dòng lệnh (CLI) **Zero-Install** phục vụ tra cứu nhanh toàn bộ topo mạng (Control Plane) và mô phỏng đường đi hop-by-hop giữa các VM / Port trên hạ tầng **Kolla OpenStack**. Thay vì chạy thủ công 7–10 lệnh `openstack server/port/subnet/router/security group show` rồi ghép chéo UUID bằng mắt, bạn chỉ cần nhập một định danh bất kỳ (Port ID, VM ID, IP, Floating IP, MAC hoặc Tên VM), công cụ sẽ dựng lại hoàn chỉnh bức tranh mạng trong 1–3 giây.

> **An toàn tuyệt đối cho Production (100% Read-Only & Zero-Install):**
> - **Read-Only:** Chỉ gọi các API `GET`/`LIST` của Nova, Neutron và Keystone thông qua `openstacksdk`. Tuyệt đối không ghi/sửa cấu hình mạng, không tác động Data Plane.
> - **Zero-Install:** Không cần `pip install`, không tạo `venv`, không làm bẩn môi trường host. Tự động mượn Python có sẵn trên host hoặc thực thi chui an toàn bên trong container `kolla_toolbox` (mỗi phiên chạy dùng thư mục `/tmp` riêng biệt và tự động dọn dẹp khi kết thúc).

---

## 1. Tác dụng chính của công cụ

- **Rút ngắn thời gian dựng topo (MTTR):** Gom đầy đủ Compute Host, Project, toàn bộ NIC/Port, MAC, Fixed IP, Floating IP, Network (`geneve`/`vlan`, `segmentation_id`, `physnet`, MTU), Subnet, Host Routes, vRouter, Static Routes, External Gateway/SNAT và Security Group Rules chỉ trong 1 lệnh duy nhất.
- **Trace đường đi Hop-by-Hop trong phạm vi OpenStack (`--src` → `--dst`):**
  - Tự phân giải luồng L2 (Same Compute Host / East-West Tunnel) và L3 (Connected Route, Static Route theo Longest Prefix Match, Floating IP DNAT/SNAT).
  - Xác định chính xác **External Boundary** (hop cuối cùng trước khi gói tin rời khỏi hạ tầng OpenStack ra mạng vật lý / Internet).
  - Hỗ trợ **Multi-NIC Appliance VM** (VyOS / Firewall / VPN VM), **VRRP/Keepalived VIP** trong `allowed_address_pairs`, và các **dải mạng Isolated / Transit tắt Gateway (`gateway_ip = None`)**.
- **Tự động phát hiện các lỗi cấu hình nguy hiểm:**
  - `[SECURITY RISK]`: Port bật `port_security=True` nhưng không gắn Security Group nào (**Default Deny All**).
  - `[ANTI-SPOOFING RISK]`: Port trên VM trung chuyển (VyOS/FW) đang bật `port_security=True` nhưng thiếu `allowed_address_pairs` cho dải IP chuyển tiếp.
  - `ASYMMETRIC ROUTING DETECTED`: Phát hiện định tuyến bất đối xứng hoặc lệch cặp NIC vào/ra khi chạy chế độ 2 chiều (`--both`).

> **Vị trí trong quy trình Troubleshoot (kết hợp cùng `ovn-tshoot`):**
> Dùng `os-topo` làm **bước soi bản đồ đầu tiên** để nắm đủ Name/ID, Compute Host, vRouter, VyOS và kiểm tra tính đối xứng Control Plane → Sau đó nếu cần đào sâu kiểm chứng Data Plane (bắt gói `tcpdump`, `ovn-trace`, OpenFlow/BFD), lấy ngay các Port ID từ output của `os-topo` để chạy `ovn-tshoot`.

---

## 2. Cấu trúc dự án & Cơ chế hoạt động

```text
os-topo/
├── tool.sh              # Entrypoint Zero-Install (tự nạp openrc + tự chọn Python 3 tầng)
├── main.py              # CLI parser, điều phối Inspect / Trace & kiểm tra đối xứng (--both)
├── .gitignore           # Chặn tuyệt đối các file *openrc*.sh và __pycache__
├── README.md
└── src/
    ├── __init__.py
    ├── client.py        # OpenStackSDK wrapper với filtered query + cache theo phiên trên RAM
    ├── resolver.py      # Tự nhận diện đầu vào: Port ID, VM ID, Fixed IP, FIP, MAC, VM Name
    ├── inspector.py     # Thu thập toàn bộ cây topo Compute + Network + Router + Security Group
    ├── tracer.py        # Giải thuật L2/L3 Hop-by-Hop, LPM routing, suy luận VyOS & No-GW subnet
    └── formatter.py     # Hiển thị kết quả dạng cây có màu ANSI (Name + UUID đầy đủ)
```

### Cơ chế Zero-Install 3 tầng trong `tool.sh`
Khi thực thi `./tool.sh`, script tự động tìm môi trường chạy theo thứ tự ưu tiên mà không cần cài đặt thêm bất kỳ gói nào:
1. **Tầng 1:** `python3` trực tiếp trên host nếu đã có `openstacksdk`.
2. **Tầng 2:** Mượn đúng Python interpreter từ shebang của lệnh `openstack` CLI đang cài sẵn trên host.
3. **Tầng 3:** Đẩy mã nguồn vào thư mục tạm cô lập (`/tmp/.os_topo_<PID>_<TS>`) bên trong container `kolla_toolbox` đang chạy, truyền biến `OS_*` an toàn (không lộ password trên `ps aux`), thực thi và tự xóa sạch thư mục tạm qua `trap EXIT`.

---

## 3. Yêu cầu chuẩn bị

Chạy công cụ trực tiếp trên **Kolla Controller / Deployment node** (hoặc node quản trị có kết nối tới OpenStack API):
1. Có quyền đọc OpenStack với **role `admin`** (tài khoản thường sẽ bị ẩn `binding:host_id`, `provider:segmentation_id` và không tra được tài nguyên xuyên Project).
2. Có sẵn file `/etc/kolla/admin-openrc.sh` (tool tự nạp) hoặc đã `source` biến môi trường `OS_*` trước khi chạy.
3. Nếu chạy bằng Tầng 3 (`kolla_toolbox`), user thực thi cần có quyền chạy `docker` / `podman` (hoặc dùng `sudo -E ./tool.sh ...`).

---

## 4. Hướng dẫn sử dụng

### Cú pháp chung
```bash
# Chế độ 1: Tra cứu toàn bộ topo của 1 đối tượng (VM hoặc Port)
./tool.sh --input <VM_ID FIP IP MAC PORT_ID VM_NAME |> [--sg-rules] [--json]

# Chế độ 2: Trace đường đi hop-by-hop giữa 2 điểm
./tool.sh --src <SOURCE> --dst <DESTINATION_OR_EXTERNAL_IP> [--both] [--json]
```

### Bảng các tùy chọn (Options)

| Tùy chọn | Viết tắt | Bắt buộc | Giải thích |
|---|---|---|---|
| `--input <TARGET>` | `-i` | Chế độ Inspect | Đối tượng cần tra cứu topo: chấp nhận **Port UUID, VM UUID, Fixed IP, Floating IP, MAC Address hoặc Tên VM**. |
| `--src <TARGET>` | — | Chế độ Trace | Điểm nguồn của luồng traffic (Port UUID, VM UUID, IP, MAC, hoặc Tên VM). Khuyên dùng **Port UUID** nếu VM có nhiều NIC hoặc IP trùng tenant. |
| `--dst <TARGET>` | — | Chế độ Trace | Điểm đích của luồng traffic (Port UUID, VM UUID, IP nội bộ, FIP, hoặc **IP ngoài hạ tầng** như `8.8.8.8`). |
| `--both` | `-b` | Không | Trace cả 2 chiều **Forward (`SRC -> DST`)** và **Reverse (`DST -> SRC`)** trong cùng 1 phiên cache, tự động so khớp và cảnh báo Asymmetric Routing. |
| `--sg-rules` | — | Không | In chi tiết toàn bộ Ingress/Egress rules của từng Security Group gắn trên các port khi dùng `--input`. |
| `--json` | — | Không | Xuất kết quả dạng JSON raw để pipe sang `jq` hoặc tích hợp vào script/automation khác. |

### Các kịch bản sử dụng phổ biến (Copy & Dùng ngay)

**1. Tra cứu full topo của một VM từ Port ID (kèm chi tiết rule Security Group)**
```bash
./tool.sh --input cb1cf573-67dc-4b4f-8bed-db159a491733 --sg-rules
```

**2. Trace đường đi 2 chiều giữa 2 VM trong cùng hạ tầng (phát hiện Asymmetric Routing & lỗi SG)**
```bash
./tool.sh --src cb1cf573-67dc-4b4f-8bed-db159a491733 --dst b5208377-0ea1-472d-8cb7-2de67f68e4ee --both
```

**3. Trace từ một VM đi ra Internet / hạ tầng ngoài (tự dừng ở External GW / SNAT)**
```bash
./tool.sh --src cb1cf573-67dc-4b4f-8bed-db159a491733 --dst 8.8.8.8
```

**4. Trace từ VM Appliance nhiều NIC (VyOS / Firewall) qua dải mạng Transit tắt Gateway**
```bash
# Tự suy luận NIC xuất phát và Next-Hop vRouter trên dải isolated:
./tool.sh --src vyos-pluginlab-01 --dst b5208377-0ea1-472d-8cb7-2de67f68e4ee --both

# Hoặc chỉ định cứng Port transit cụ thể của VyOS để loại trừ suy luận NIC:
./tool.sh --src b5de5712-e799-43ed-83d6-f6b5a06f3684 --dst b5208377-0ea1-472d-8cb7-2de67f68e4ee --both
```

**5. Xuất JSON để lọc nhanh bằng `jq`**
```bash
./tool.sh --input cb1cf573-67dc-4b4f-8bed-db159a491733 --json | jq '.vm, .ports[].network'
```

---

## 5. Bảng đọc kết quả chẩn đoán nhanh

### Kết quả Trace (`RESULT`)

| Trạng thái (`RESULT`) | Ý nghĩa | Hành động cần làm |
|---|---|---|
| `REACHED_INTERNAL_L2` | Hai VM nằm cùng L2 Subnet (Switching nội bộ). | Kiểm tra Security Group 2 đầu; nếu khác Compute Host và ping vẫn rớt thì kiểm tra Geneve Tunnel bằng `ovn-tshoot --ovs`. |
| `REACHED_INTERNAL_L3` / `REACHED_INTERNAL_VIA_FIP` | Thông tuyến Control Plane qua vRouter (hoặc FIP DNAT). | Chạy kèm `--both` để đảm bảo chiều về đối xứng; kiểm tra Security Group & Firewall trong OS. |
| `REACHED_INTERNAL_VIA_INFERRED_HOP` | Đã nối được đường tới đích thông qua **ít nhất 1 chặng suy luận** (đi xuyên VM VyOS/FW hoặc đi qua subnet tắt Gateway). | **Bắt buộc SSH vào VM nguồn / VyOS** kiểm tra `ip route` và firewall/NAT bên trong OS (API OpenStack không đọc được OS bên trong VM). |
| `EXITED_OPENSTACK_INFRA` / `EXITED_INFRA_PROVIDER_NET` | Gói tin đã chạm biên External Network / Provider VLAN và thoát khỏi OpenStack. | Nếu đích là IP ngoài thì bình thường (xem mục `nat_behavior`). Nếu đích là **VM nội bộ** mà rơi vào đây -> **thiếu Static Route Peering** trên vRouter (rò rỉ traffic ra Default Route `0.0.0.0/0`). |
| `STOPPED_AT_VM_APPLIANCE` | Gói tin đã tới cổng vào của VM Appliance (VyOS/FW), nhưng tool không suy luận được NIC ra tiếp theo. | SSH trực tiếp vào VM Appliance hiển thị ở hop cuối để kiểm tra bảng định tuyến nội bộ. |
| `DROPPED_NO_GATEWAY` | Subnet nguồn tắt Gateway, không có Host Route và không có vRouter nào trên subnet đó có route tới đích. | Kiểm tra lại thiết kế Subnet hoặc kiểm tra xem next-hop có phải là một VM Appliance khác trên cùng L2 hay không. |
| `DROPPED_NO_ROUTE` | vRouter không có Connected Route, Static Route và cũng không gắn External Gateway. | Bổ sung Static Route hoặc gắn External Gateway trên vRouter. |
| `BROKEN_STATIC_ROUTE` | Static Route trên vRouter trỏ tới `nexthop` không thuộc bất kỳ interface nào của vRouter đó. | Sửa lại `nexthop` hoặc gắn interface subnet transit vào vRouter. |
| `ROUTING_LOOP_DETECTED` | Hai vRouter / Appliance đang đẩy gói tin vòng lặp qua lại. | Soi lại Static Route trên các hop vừa liệt kê để cắt vòng lặp. |

### Cảnh báo tự động (`WARNING` & Symmetry Check)

| Cảnh báo | Ý nghĩa & Mức độ |
|---|---|
| `[SECURITY RISK]` | Port đang bật `port_security=True` nhưng **không gắn Security Group nào** → OVN/OVS áp **DEFAULT DENY ALL**, chặn toàn bộ gói tin. Cần gắn SG hoặc tắt port security nếu là port transit. |
| `[ANTI-SPOOFING RISK]` | Port trên VM trung chuyển (VyOS/FW) đang bật `port_security=True` mà thiếu `allowed_address_pairs` bao phủ IP nguồn/đích → OVN/OVS sẽ drop gói tin forward. |
| `[INFERRED]` | Chặng đường được suy luận từ topo Neutron (vì subnet tắt GW hoặc đi xuyên VM Appliance). Cần đối chiếu lại bảng route trong OS thực tế. |
| `ASYMMETRIC ROUTING DETECTED` | Đường đi chiều Forward và Reverse lệch nhau (khác tập vRouter/Appliance, một chiều rớt ra External GW, hoặc lệch cặp NIC vào/ra). Rất dễ bị Stateful Firewall / Conntrack drop. |

---

## 6. Giới hạn kỹ thuật (Cần nắm rõ)

- **Phạm vi Control Plane:** `os-topo` đọc trạng thái cấu hình từ OpenStack API (Nova/Neutron/Keystone). Nó **không** chạy `tcpdump`, **không** mô phỏng OVN/OpenFlow datapath và **không** đọc được bảng route/iptables nằm bên trong Guest OS (như static route gõ tay trong Linux hoặc cấu hình trong VyOS).
- **Trùng IP giữa các Tenant:** Nếu truyền IP trùng nhau giữa 2 Project, tool sẽ cố tình báo lỗi và liệt kê danh sách Port ID trùng thay vì đoán bừa — hãy truyền trực tiếp **Port UUID** trong trường hợp này.
