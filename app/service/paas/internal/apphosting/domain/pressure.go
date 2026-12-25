package domain

import paasv1 "github.com/xiak/matrix/api/paas/v1"

// DeploymentPressure is evaluated on one validated, paired observation.
// Missing samples and the hysteresis band must not clear an ongoing incident.
func DeploymentPressure(runtime paasv1.DeploymentRuntimeObservation, resources paasv1.DeploymentResourceObservation) string {
	clear := len(runtime.Instances) > 0 && len(resources.Instances) == len(runtime.Instances)
	warning := false
	instances := make(map[paasv1.ResourceID]bool, len(runtime.Instances))
	for _, v := range runtime.Instances {
		instances[v.ID] = true
		if v.Health == paasv1.DeploymentInstanceHealthUnhealthy || v.State == paasv1.DeploymentInstanceDead || v.State == paasv1.DeploymentInstanceExited {
			return "CRITICAL"
		}
		if v.State == paasv1.DeploymentInstancePaused || v.State == paasv1.DeploymentInstanceRestarting {
			warning = true
		}
		if v.State != paasv1.DeploymentInstanceRunning || (v.Health != paasv1.DeploymentInstanceHealthNone && v.Health != paasv1.DeploymentInstanceHealthHealthy) {
			clear = false
		}
	}
	for _, v := range resources.Instances {
		if !instances[v.ID] {
			return ""
		}
		delete(instances, v.ID)
		var peak float64
		if cpu := v.CPU.Value; v.CPU.State == paasv1.MeasurementAvailable && cpu != nil && cpu.LimitCPUMillis > 0 {
			peak = cpu.UsedCores * 1000 / float64(cpu.LimitCPUMillis)
		} else {
			clear = false
		}
		if memory := v.Memory.Value; v.Memory.State == paasv1.MeasurementAvailable && memory != nil && memory.LimitBytes > 0 {
			peak = max(peak, float64(memory.UsedBytes)/float64(memory.LimitBytes))
		} else {
			clear = false
		}
		if peak >= 0.9 {
			return "CRITICAL"
		}
		if peak >= 0.8 {
			warning = true
		}
		if peak > 0.7 {
			clear = false
		}
	}
	if warning {
		return "WARNING"
	}
	if clear {
		return "NORMAL"
	}
	return ""
}
