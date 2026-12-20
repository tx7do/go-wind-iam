package data

import (
	"testing"

	"github.com/tx7do/go-utils/mapper"

	monitorV1 "go-wind-iam/api/gen/go/monitor/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/monitoralertrule"
)

func TestCopierConvertsEnumColumn(t *testing.T) {
	m := mapper.NewCopierMapper[monitorV1.MonitorAlertRule, ent.MonitorAlertRule]()
	conv := mapper.NewEnumTypeConverter[monitorV1.MetricType, monitoralertrule.Metric](
		monitorV1.MetricType_name, monitorV1.MetricType_value,
	)
	m.AppendConverters(conv.NewConverterPair())

	metric := monitoralertrule.Metric("METRIC_FAILED_LOGINS")
	e := &ent.MonitorAlertRule{
		Metric: &metric,
	}
	dto := m.ToDTO(e)
	t.Logf("metric dto = %v", dto.GetMetric())
	if dto.GetMetric() != monitorV1.MetricType_METRIC_FAILED_LOGINS {
		t.Fatalf("enum not converted: %v", dto.GetMetric())
	}
}

// copier 只在「两侧都是指针」时套用注册的类型转换器（可选字段），值字段会静默
// 跳过转换恒落 0 值——这条用例钉住该约定：新增字符串枚举列必须 proto optional +
// ent Optional/Nillable 两侧同形（见 enum-copier 教训）。
func TestMapperConvertsEnumColumn(t *testing.T) {
	m := mapper.NewCopierMapper[monitorV1.MonitorAlertRule, ent.MonitorAlertRule]()
	conv := mapper.NewEnumTypeConverter[monitorV1.MetricType, monitoralertrule.Metric](
		monitorV1.MetricType_name, monitorV1.MetricType_value,
	)
	m.AppendConverters(conv.NewConverterPair())

	metric := monitoralertrule.Metric("METRIC_FAILED_LOGINS")
	e := &ent.MonitorAlertRule{Metric: &metric}
	dto := m.ToDTO(e)
	if dto.GetMetric() != monitorV1.MetricType_METRIC_FAILED_LOGINS {
		t.Fatalf("enum column not converted: %v", dto.GetMetric())
	}
}
