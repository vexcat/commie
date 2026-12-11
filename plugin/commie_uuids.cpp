// Clang plugin: list every record with __declspec(uuid(...)) in the translation unit.
//
// Runs after the main action, so a normal compile still produces its object file; the
// uuid list is a by-product of the same parse (replacing a second compile that probed
// each candidate with __uuidof). Names are printed the way clang's CodeView emitter
// names records, so they match the type names in the PDB.
//
// Output (plugin arg = path): one line per record, "guid<TAB>qualified name<TAB>tag", tag
// being the keyword it was declared with (class/struct/union/__interface): MIDL coclasses
// are `class`, ksmedia-style named GUIDs (DEFINE_GUIDSTRUCT) are `struct`.
// Load with:
//   -Xclang -load -Xclang commie_uuids.so -Xclang -add-plugin -Xclang commie-uuids
//   -Xclang -plugin-arg-commie-uuids -Xclang <out path>

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Attr.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/DeclTemplate.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendPluginRegistry.h"
#include "llvm/Support/raw_ostream.h"

#include <set>
#include <string>

using namespace clang;

namespace {

class Visitor : public RecursiveASTVisitor<Visitor> {
public:
    Visitor(ASTContext &Ctx, llvm::raw_ostream &OS) : OS(OS), PP(Ctx.getPrintingPolicy()) {
        // Mirror CGDebugInfo::getPrintingPolicy() for CodeView.
        PP.MSVCFormatting = true;
        PP.SplitTemplateClosers = true;
        PP.PrintAsCanonical = true;
        PP.UsePreferredNames = false;
        PP.AlwaysIncludeTypeForTemplateArgument = true;
        PP.UseEnumerators = false;
        PP.SuppressInlineNamespace = llvm::to_underlying(PrintingPolicy::SuppressInlineNamespaceMode::All);
    }

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitCXXRecordDecl(CXXRecordDecl *D) {
        const UuidAttr *A = D->getMostRecentDecl()->getAttr<UuidAttr>();
        if (!A || D->isDependentContext())
            return true;
        if (!Seen.insert(D->getCanonicalDecl()).second)
            return true;
        // Debug info describes the definition; a forward declaration may sit in another
        // context (outside the extern "C" block that encloses the definition).
        const CXXRecordDecl *Def = D->getDefinition() ? D->getDefinition() : D;
        OS << A->getGuid().lower() << '\t' << debugName(Def) << '\t' << D->getKindName() << '\n';
        return true;
    }

private:
    /// The record's name as CodeView debug info spells it. CGDebugInfo scopes a declaration
    /// only by an enclosing namespace or record; any other context (an `extern "C" {}`
    /// block, ...) makes it global. So a header included inside a namespace but wrapping its
    /// declarations in extern "C" (CDOSys.h includes ocidl.h inside namespace CDO) yields
    /// `IConnectionPoint`, not `CDO::IConnectionPoint`, in the PDB.
    std::string debugName(const CXXRecordDecl *D) const {
        std::string Name;
        llvm::raw_string_ostream NS(Name);
        D->getNameForDiagnostic(NS, PP, /*Qualified=*/false);
        for (const DeclContext *C = D->getDeclContext(); C; C = C->getParent()) {
            std::string Scope;
            if (const auto *N = dyn_cast<NamespaceDecl>(C)) {
                if (N->isAnonymousNamespace())
                    Scope = "`anonymous namespace'";
                else
                    Scope = N->getName().str();
            } else if (const auto *R = dyn_cast<RecordDecl>(C)) {
                llvm::raw_string_ostream RS(Scope);
                R->getNameForDiagnostic(RS, PP, /*Qualified=*/false);
            } else {
                break;
            }
            Name = Scope + "::" + Name;
        }
        return Name;
    }

public:

private:
    llvm::raw_ostream &OS;
    PrintingPolicy PP;
    std::set<const Decl *> Seen;
};

class Consumer : public ASTConsumer {
public:
    explicit Consumer(std::string Path) : Path(std::move(Path)) {}
    void HandleTranslationUnit(ASTContext &Ctx) override {
        std::error_code EC;
        llvm::raw_fd_ostream OS(Path, EC);
        if (EC) {
            llvm::errs() << "commie-uuids: " << Path << ": " << EC.message() << '\n';
            return;
        }
        Visitor(Ctx, OS).TraverseDecl(Ctx.getTranslationUnitDecl());
    }

private:
    std::string Path;
};

class Action : public PluginASTAction {
protected:
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &, llvm::StringRef) override {
        return std::make_unique<Consumer>(Path);
    }
    bool ParseArgs(const CompilerInstance &, const std::vector<std::string> &Args) override {
        if (Args.size() != 1) {
            llvm::errs() << "commie-uuids: expected one argument (output path)\n";
            return false;
        }
        Path = Args[0];
        return true;
    }
    ActionType getActionType() override { return AddAfterMainAction; }

private:
    std::string Path;
};

} // namespace

static FrontendPluginRegistry::Add<Action> X("commie-uuids", "list records with __declspec(uuid)");
