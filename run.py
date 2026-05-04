import sys, os
_this_dir = os.path.dirname(os.path.abspath(__file__))
_parent   = os.path.dirname(_this_dir)
if _parent not in sys.path: sys.path.insert(0, _parent)
if _this_dir not in sys.path: sys.path.insert(0, _this_dir)

# If no args → launch interactive TUI
# If args given → use legacy CLI
if len(sys.argv) == 1:
    from tui import main_menu
    main_menu()
else:
    from flowrec.cli.commands import main
    main()
