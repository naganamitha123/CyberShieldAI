
import threading
import time
from collections import deque, defaultdict

from scapy.all import sniff, IP, TCP, UDP, ICMP


class PacketMonitor:

    def __init__(self):
        self.running = False
        self.thread = None
        self.lock = threading.Lock()

        self.packet_count = 0
        self.bytes_transferred = 0
        self.ports_accessed = set()
        self.start_time = None
        self.latest_packets = deque(maxlen=100)

        self.protocols = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "OTHER": 0
        }

        self.error = None

        # Anomaly detection settings
        self.RATE_LIMIT = 100
        self.RATE_WINDOW = 5

        self.PORT_SCAN_LIMIT = 12
        self.PORT_SCAN_WINDOW = 10

        # Rolling packet history
        self.packet_times = deque()
        self.source_ports = defaultdict(deque)

        # Recent anomaly alerts
        self.anomalies = deque(maxlen=20)

        self.last_rate_alert = 0
        self.last_scan_alert = {}

    def add_anomaly(self, anomaly_type, source_ip, description):

        self.anomalies.appendleft({
            "type": anomaly_type,
            "source_ip": source_ip,
            "description": description,
            "timestamp": time.strftime("%H:%M:%S")
        })

    def process_packet(self, packet):

        if IP not in packet:
            return

        current_time = time.time()

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        packet_size = len(packet)

        protocol = "OTHER"
        destination_port = None

        if TCP in packet:
            protocol = "TCP"
            destination_port = packet[TCP].dport

        elif UDP in packet:
            protocol = "UDP"
            destination_port = packet[UDP].dport

        elif ICMP in packet:
            protocol = "ICMP"

        with self.lock:

            self.packet_count += 1
            self.bytes_transferred += packet_size
            self.protocols[protocol] += 1

            if destination_port is not None:
                self.ports_accessed.add(destination_port)

            self.latest_packets.append({
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "protocol": protocol,
                "destination_port": destination_port,
                "packet_size": packet_size,
                "timestamp": time.strftime("%H:%M:%S")
            })

            # RULE 1: HIGH PACKET RATE
            self.packet_times.append(current_time)

            while (
                self.packet_times
                and current_time - self.packet_times[0] > self.RATE_WINDOW
            ):
                self.packet_times.popleft()

            if len(self.packet_times) > self.RATE_LIMIT:

                if current_time - self.last_rate_alert > self.RATE_WINDOW:

                    self.add_anomaly(
                        "High Traffic Rate",
                        src_ip,
                        f"More than {self.RATE_LIMIT} IP packets "
                        f"detected within {self.RATE_WINDOW} seconds."
                    )

                    self.last_rate_alert = current_time

            # RULE 2: POSSIBLE PORT SCAN
            if destination_port is not None:

                port_events = self.source_ports[src_ip]

                port_events.append((current_time, destination_port))

                while (
                    port_events
                    and current_time - port_events[0][0]
                    > self.PORT_SCAN_WINDOW
                ):
                    port_events.popleft()

                distinct_ports = {
                    port for timestamp, port in port_events
                }

                if len(distinct_ports) >= self.PORT_SCAN_LIMIT:

                    last_alert = self.last_scan_alert.get(src_ip, 0)

                    if current_time - last_alert > self.PORT_SCAN_WINDOW:

                        self.add_anomaly(
                            "Possible Port Scan",
                            src_ip,
                            f"Contacted {len(distinct_ports)} different "
                            f"destination ports within "
                            f"{self.PORT_SCAN_WINDOW} seconds."
                        )

                        self.last_scan_alert[src_ip] = current_time

    def capture(self):

        try:
            while self.running:

                sniff(
                    iface=None,
                    prn=self.process_packet,
                    store=False,
                    timeout=1
                )

        except Exception as error:
            self.error = str(error)
            print("PACKET CAPTURE ERROR:", repr(error), flush=True)

        finally:
            self.running = False

    def start(self):

        if self.running:
            return {
                "status": "Running",
                "message": "Monitoring is already active"
            }

        if self.thread and self.thread.is_alive():
            return {
                "status": "Starting",
                "message": "Previous capture thread is closing"
            }

        with self.lock:

            self.packet_count = 0
            self.bytes_transferred = 0
            self.ports_accessed.clear()
            self.latest_packets.clear()

            self.packet_times.clear()
            self.source_ports.clear()
            self.anomalies.clear()

            self.last_rate_alert = 0
            self.last_scan_alert.clear()

            self.protocols = {
                "TCP": 0,
                "UDP": 0,
                "ICMP": 0,
                "OTHER": 0
            }

        self.error = None
        self.start_time = time.time()
        self.running = True

        self.thread = threading.Thread(
            target=self.capture,
            daemon=True
        )

        self.thread.start()

        return {
            "status": "Running",
            "message": "Live packet monitoring started"
        }

    def stop(self):

        self.running = False

        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2)

        return {
            "status": "Stopped",
            "message": "Live monitoring stopped"
        }

    def get_data(self):

        with self.lock:

            duration = 0

            if self.start_time:
                duration = round(time.time() - self.start_time, 2)

            return {
                "status": "Running" if self.running else "Stopped",
                "packet_count": self.packet_count,
                "bytes_transferred": self.bytes_transferred,
                "duration": duration,
                "ports_accessed": len(self.ports_accessed),
                "protocols": self.protocols.copy(),
                "packets": list(self.latest_packets),
                "anomalies": list(self.anomalies),
                "error": self.error
            }


monitor = PacketMonitor()
