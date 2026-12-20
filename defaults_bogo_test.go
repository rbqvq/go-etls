package tls

import "slices"

func bogoKeySharePreferences(supportedCurves []CurveID) []CurveID {
	keySharePreferences := make([]CurveID, 0, 2)
	for _, curveID := range supportedCurves {
		keySharePreferences = append(keySharePreferences, curveID)

		if isGREASE(curveID) {
			continue
		}

		if !isHybridKeyExchange(curveID) {
			break
		}

		curveID = curveForHybrid(curveID)
		if !slices.Contains(supportedCurves, curveID) {
			break
		}

		keySharePreferences = append(keySharePreferences, curveID)
		break
	}
	return keySharePreferences
}
