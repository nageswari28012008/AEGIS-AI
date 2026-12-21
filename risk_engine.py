
class RiskEngine:

    def calculate_risk(self, failed_logins, connections,
                       unique_destinations, outbound_mb,
                       new_device, unusual_hour, is_anomaly):

        risk_score = 0
        reasons = []

        # 1. Failed login analysis
        if failed_logins >= 10:
            risk_score += 25
            reasons.append("High number of failed login attempts")
        elif failed_logins >= 5:
            risk_score += 15
            reasons.append("Multiple failed login attempts")

        # 2. Network connection analysis
        if connections >= 150:
            risk_score += 15
            reasons.append("Unusually high network connections")

        # 3. Destination analysis
        if unique_destinations >= 20:
            risk_score += 15
            reasons.append("Connections to many unique destinations")

        # 4. Outbound data analysis
        if outbound_mb >= 500:
            risk_score += 20
            reasons.append("Unusually high outbound data transfer")

        # 5. New device analysis
        if new_device == 1:
            risk_score += 10
            reasons.append("Access from a new device")

        # 6. Unusual time analysis
        if unusual_hour == 1:
            risk_score += 5
            reasons.append("Activity during an unusual hour")

        # 7. Machine learning result
        if is_anomaly:
            risk_score += 10
            reasons.append("Machine learning detected anomalous activity")

        # Maximum score = 100
        risk_score = min(risk_score, 100)

        # Risk classification
        if risk_score >= 75:
            risk_level = "CRITICAL"
            action = "Administrator approval and emergency review required"

        elif risk_score >= 50:
            risk_level = "HIGH"
            action = "Escalate for security review"

        elif risk_score >= 25:
            risk_level = "MEDIUM"
            action = "Generate security warning"

        else:
            risk_level = "LOW"
            action = "Continue monitoring"

        return risk_score, risk_level, reasons, action


if __name__ == "__main__":

    engine = RiskEngine()

    # Sample suspicious event for testing
    result = engine.calculate_risk(
        failed_logins=12,
        connections=180,
        unique_destinations=25,
        outbound_mb=650,
        new_device=1,
        unusual_hour=1,
        is_anomaly=True
    )

    score, level, reasons, action = result

    print("\n===== AEGIS AI RISK ANALYSIS =====")
    print("Risk Score:", score, "/ 100")
    print("Risk Level:", level)

    print("\nDetected Risk Factors:")

    for reason in reasons:
        print("-", reason)

    print("\nRecommended Security Action:")
    print(action)
