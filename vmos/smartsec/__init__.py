"""Yado One SmartSecurity: behaviour-based protection for every machine, applied by default.

It does not look for known viruses (the antivirus does that). It looks for behaviour that a healthy business machine does not show, which is how new and AI-written malware is caught:
  * catalog.py   what the guards are (each can be switched on or off, with a plain description), and the ten information sources Horizon Watch reads
  * rules.py     the behaviour rules: what a clean Windows boot and normal business software do, and what does not belong
  * baseline.py  what is normal for one machine, learned while it is healthy
  * intel.py     Horizon Watch: reads ten well-known security sources on a schedule, keeps indicators of compromise, and writes the Horizon Brief
  * service.py   SmartSecurity: takes in what the sensor and the firewall see, decides, quarantines, warns, and (if allowed) swaps in a clean machine
  * sensor/      the small programs that run inside a machine and report what it is doing (Windows, Linux)
"""
