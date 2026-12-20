// Package interceptor 提供带运行时开关的 ent 查询拦截器。
//
// 家族的 go-crud SoftDeleteInterceptor 无条件注入 deleted_at IS NULL，
// 没有绕行口子——回收站列表恰恰需要看到已软删行。本包在保持同语义
// （fail-closed）的前提下加一个 ctx 开关：需要回收站视图的查询显式带
// WithSoftDeletedVisible(ctx)，其余一切查询照旧过滤。
package interceptor

import (
	"context"
	"fmt"
	"reflect"

	"entgo.io/ent"
	"entgo.io/ent/dialect/sql"
)

type softDeletedVisibleKey struct{}

// WithSoftDeletedVisible 让本次查询可见已软删行（跳过 deleted_at IS NULL 注入）。
// 仅供回收站列表等运维查询使用，业务查询严禁携带。
func WithSoftDeletedVisible(ctx context.Context) context.Context {
	return context.WithValue(ctx, softDeletedVisibleKey{}, true)
}

// SoftDeletedVisible 是否要求可见已软删行。
func SoftDeletedVisible(ctx context.Context) bool {
	v, _ := ctx.Value(softDeletedVisibleKey{}).(bool)
	return v
}

// RecyclableInterceptor 软删除查询过滤（与 go-crud 的 SoftDeleteInterceptor
// 同语义：deleted_at IS NULL，注入失败 fail-closed 报错），但支持 ctx 绕行。
func RecyclableInterceptor() ent.Interceptor {
	return ent.InterceptFunc(func(next ent.Querier) ent.Querier {
		return ent.QuerierFunc(func(ctx context.Context, query ent.Query) (ent.Value, error) {
			if !SoftDeletedVisible(ctx) {
				if err := injectDeletedAtNotNullWhere(query); err != nil {
					return nil, err
				}
			}
			return next.Query(ctx, query)
		})
	})
}

// injectDeletedAtNotNullWhere 给查询补 deleted_at IS NULL 谓词。
// 实现与 go-crud interceptor.injectSoftDeleteWhere 同构（其实现私有，无法复用）。
func injectDeletedAtNotNullWhere(query ent.Query) error {
	rv := reflect.ValueOf(query)
	mf := rv.MethodByName("Where")
	if !mf.IsValid() || mf.Kind() != reflect.Func {
		// fail-closed：注入失败必须报错而非静默跳过，
		// 否则 deleted_at 过滤悄悄消失、已删除数据被重新暴露。
		return fmt.Errorf("security: soft-delete where-injection failed: query has no usable Where method (%T)", query)
	}

	mt := mf.Type()
	if !mt.IsVariadic() || mt.NumIn() != 1 {
		return fmt.Errorf("security: soft-delete where-injection failed: unexpected Where signature (%T)", query)
	}

	elem := mt.In(0).Elem()
	selPtrType := reflect.TypeOf((*sql.Selector)(nil))
	if elem.Kind() != reflect.Func || elem.NumIn() < 1 || elem.In(0) != selPtrType {
		return fmt.Errorf("security: soft-delete where-injection failed: unexpected predicate signature (%T)", query)
	}

	fn := func(s *sql.Selector) {
		s.Where(sql.IsNull(s.C("deleted_at")))
	}
	valFn := reflect.ValueOf(fn)

	if valFn.Type() != elem {
		if valFn.Type().ConvertibleTo(elem) {
			valFn = valFn.Convert(elem)
		} else {
			valFn = reflect.MakeFunc(elem, func(in []reflect.Value) []reflect.Value {
				s := in[0].Interface().(*sql.Selector)
				fn(s)
				return nil
			})
		}
	}

	slice := reflect.MakeSlice(reflect.SliceOf(elem), 1, 1)
	slice.Index(0).Set(valFn)
	mf.CallSlice([]reflect.Value{slice})

	return nil
}
