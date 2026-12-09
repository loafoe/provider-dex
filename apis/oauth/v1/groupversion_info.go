/*
Copyright 2026 Andy Lo-A-Foe.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package v1 contains the v1 group OAuth resources of the Dex provider.
// +kubebuilder:object:generate=true
// +groupName=oauth.dex.crossplane.io
// +versionName=v1
package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Package type metadata.
const (
	Group   = "oauth.dex.crossplane.io"
	Version = "v1"
)

var (
	// SchemeGroupVersion is group version used to register these objects
	SchemeGroupVersion = schema.GroupVersion{Group: Group, Version: Version}

	// SchemeBuilder is used to add go types to the GroupVersionKind scheme
	SchemeBuilder = &schemeBuilder{gv: SchemeGroupVersion}
)

// schemeBuilder collects types to register in a Scheme. It replaces the
// deprecated controller-runtime scheme.Builder.
type schemeBuilder struct {
	gv    schema.GroupVersion
	types []runtime.Object
}

// Register adds types to the builder.
func (b *schemeBuilder) Register(objs ...runtime.Object) *schemeBuilder {
	b.types = append(b.types, objs...)
	return b
}

// AddToScheme adds the registered types to s.
func (b *schemeBuilder) AddToScheme(s *runtime.Scheme) error {
	s.AddKnownTypes(b.gv, b.types...)
	metav1.AddToGroupVersion(s, b.gv)
	return nil
}
