//! Resolve individual callable fields at a MIR call site.
use super::{
    CallableArgument, CallableOrigin, CallableParameter, Instance, StableDefPathHash, TyCtxt,
    TyKind, callable_inner, mir, ty,
};
use crate::artifact::CallableField;
use rustc_middle::ty::EarlyBinder;
use rustc_middle::ty::adjustment::PointerCoercion;
use std::collections::HashSet;

pub(super) struct Resolver<'a, 'tcx> {
    pub tcx: TyCtxt<'tcx>,
    pub body: &'a mir::Body<'tcx>,
    pub origin: Instance<'tcx>,
    pub block: mir::BasicBlock,
}

impl<'tcx> Resolver<'_, 'tcx> {
    pub(super) fn bind(
        &self,
        index: u32,
        operand: &mir::Operand<'tcx>,
        bindings: &mut Vec<CallableArgument>,
    ) {
        let Some(place) = operand.place() else { return };
        let mut paths = Vec::new();
        let mut active = Vec::new();
        self.leaves(
            self.instantiate(operand.ty(&self.body.local_decls, self.tcx)),
            &mut Vec::new(),
            &mut paths,
            &mut active,
        );
        while let Some(path) = paths.pop() {
            if let Some((origin, closure)) = self.resolve(place, &path) {
                // Erasure selects the closure here, but each captured callable
                // retains its own supplier inside the environment.
                if let Some(ty) = closure {
                    self.leaves(
                        self.instantiate(ty),
                        &mut path.clone(),
                        &mut paths,
                        &mut active,
                    );
                }
                bindings.push(CallableArgument {
                    callee_parameter: CallableParameter::value(index, path),
                    origin,
                });
            }
        }
    }

    // Substitute exactly once. Instantiated field types can refer to the
    // caller's generic parameters, whose indices belong to a different body.
    fn instantiate(&self, ty: ty::Ty<'tcx>) -> ty::Ty<'tcx> {
        EarlyBinder::bind(ty)
            .instantiate(self.tcx, self.origin.args)
            .skip_norm_wip()
    }

    fn leaves(
        &self,
        ty: ty::Ty<'tcx>,
        path: &mut Vec<CallableField>,
        out: &mut Vec<Vec<CallableField>>,
        active: &mut Vec<ty::Ty<'tcx>>,
    ) {
        let ty = callable_inner(ty);
        // Allow Wrapper<Wrapper<T>> to descend into its type argument.
        // A recursive field such as &Node<(T,)> can grow its arguments
        // forever, so equality of instantiated types alone is insufficient.
        if active.iter().any(|outer| {
            *outer == ty
                || (matches!((outer.kind(), ty.kind()),
                (TyKind::Adt(a, _), TyKind::Adt(b, _)) if a == b)
                    && !outer.walk().any(|arg| arg.as_type() == Some(ty)))
        }) {
            return;
        }
        active.push(ty);
        let mut visit = |field, ty| {
            path.push(field);
            self.leaves(ty, path, out, active);
            path.pop();
        };
        match *ty.kind() {
            TyKind::Dynamic(predicates, _)
                if predicates
                    .principal_def_id()
                    .is_some_and(|id| self.tcx.is_fn_trait(id)) =>
            {
                out.push(path.clone());
            }
            TyKind::Tuple(fields) => {
                for (i, ty) in fields.iter().enumerate() {
                    visit(
                        CallableField::Field(u32::try_from(i).expect("field index fits in u32")),
                        ty,
                    );
                }
            }
            TyKind::Closure(def, args) => {
                for (i, ty) in args.as_closure().upvar_tys().iter().enumerate() {
                    visit(
                        CallableField::Capture(
                            StableDefPathHash::from_def_id(self.tcx, def),
                            u32::try_from(i).expect("field index fits in u32"),
                        ),
                        ty,
                    );
                }
            }
            TyKind::Adt(def, args) if def.is_struct() => {
                for (i, field) in def.non_enum_variant().fields.iter().enumerate() {
                    visit(
                        CallableField::Field(u32::try_from(i).expect("field index fits in u32")),
                        field.ty(self.tcx, args),
                    );
                }
            }
            _ => {}
        }
        active.pop();
    }

    fn fields(&self, place: mir::Place<'tcx>) -> Option<Vec<CallableField>> {
        let mut path = Vec::new();
        for (base, projection) in place.iter_projections() {
            match projection {
                mir::ProjectionElem::Deref => {}
                mir::ProjectionElem::Field(field, _) => {
                    let ty = base.ty(&self.body.local_decls, self.tcx).ty;
                    path.push(match *ty.kind() {
                        TyKind::Closure(def, _) => CallableField::Capture(
                            StableDefPathHash::from_def_id(self.tcx, def),
                            field.as_u32(),
                        ),
                        TyKind::Tuple(_) => CallableField::Field(field.as_u32()),
                        TyKind::Adt(def, _) if def.is_struct() => {
                            CallableField::Field(field.as_u32())
                        }
                        _ => return None,
                    });
                }
                _ => return None,
            }
        }
        Some(path)
    }

    fn resolve(
        &self,
        mut place: mir::Place<'tcx>,
        suffix: &[CallableField],
    ) -> Option<(CallableOrigin, Option<ty::Ty<'tcx>>)> {
        let mut fields = self.fields(place)?;
        fields.extend_from_slice(suffix);
        let mut block = self.block;
        let mut seen = HashSet::new();
        while seen.insert(block) {
            for statement in self.body[block].statements.iter().rev() {
                let mir::StatementKind::Assign(assignment) = &statement.kind else {
                    continue;
                };
                let (dest, value) = &**assignment;
                if dest.local != place.local {
                    continue;
                }
                let written = self.fields(*dest)?;
                if !fields.starts_with(&written) {
                    if written.starts_with(&fields) {
                        return None;
                    }
                    continue;
                }
                fields.drain(..written.len());
                place = match value {
                    mir::Rvalue::Use(op) => op.place()?,
                    mir::Rvalue::Ref(_, _, source) => *source,
                    mir::Rvalue::Aggregate(kind, operands) => {
                        let (&first, rest) = fields.split_first()?;
                        let index = match (&**kind, first) {
                            (
                                mir::AggregateKind::Tuple | mir::AggregateKind::Adt(..),
                                CallableField::Field(i),
                            ) => i,
                            (
                                mir::AggregateKind::Closure(def, _),
                                CallableField::Capture(id, i),
                            ) if id == StableDefPathHash::from_def_id(self.tcx, *def) => i,
                            _ => return None,
                        };
                        fields = rest.to_vec();
                        operands.iter().nth(index as usize)?.place()?
                    }
                    mir::Rvalue::Cast(
                        mir::CastKind::PointerCoercion(PointerCoercion::Unsize, _),
                        source,
                        _,
                    ) => {
                        let ty = callable_inner(source.ty(&self.body.local_decls, self.tcx));
                        if fields.is_empty() {
                            if matches!(ty.kind(), TyKind::Closure(..)) {
                                return Some((CallableOrigin::Local, Some(ty)));
                            }
                            // Check the concrete callable, but keep the original F
                            // so the supplier can be followed across the erasure.
                            if matches!(
                                callable_inner(self.instantiate(ty)).kind(),
                                TyKind::FnDef(..)
                            ) {
                                return Some((super::callable_origin(ty)?, None));
                            }
                            return None;
                        }
                        source.place()?
                    }
                    _ => return None,
                };
                let mut path = self.fields(place)?;
                path.append(&mut fields);
                fields = path;
            }
            if block == mir::START_BLOCK {
                let index = place.local.as_usize().checked_sub(1)?;
                return (index < self.body.arg_count).then(|| {
                    (
                        CallableOrigin::Forwarded(CallableParameter::value(
                            place.local.as_u32() - 1,
                            fields,
                        )),
                        None,
                    )
                });
            }
            let &[pred] = self.body.basic_blocks.predecessors()[block].as_slice() else {
                return None;
            };
            match &self.body[pred].terminator().kind {
                mir::TerminatorKind::Goto { .. } => {}
                mir::TerminatorKind::Call {
                    destination,
                    target: Some(target),
                    ..
                } if *target == block && destination.local != place.local => {}
                _ => return None,
            }
            block = pred;
        }
        None
    }
}
